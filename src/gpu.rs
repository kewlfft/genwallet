//! GPU search on OpenCL (`vanity.cl`). The host sends only public points: private keys
//! never reach the GPU.
//!
//! A launch walks `base·G + i·G` for `i` from 0. Each work-item takes `iters` batches of
//! `BATCH` consecutive points around their centres, as `ec_walk` does; work-items follow each
//! other within a group of `GROUP`, and groups within the launch.

use std::ptr::null_mut;
use std::thread::sleep;
use std::time::Duration;

use k256::{ProjectivePoint, Scalar};
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_device_id};

use crate::ec_walk::{Affine, affine_run, times_g};
use crate::glv::{PER_POINT, limbs};
use crate::pattern::Pattern;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const SOURCE: &str = include_str!("vanity.cl");
/// Points per batch inversion.
const BATCH: usize = 256;
/// Work-items per group.
const GROUP: usize = 128;
const MAX_HITS: usize = 256;

/// Launch size.
#[derive(Clone, Copy)]
pub struct Size {
    groups: usize,
    iters: usize,
    /// End the launch soon after its first hit.
    stop_on_hit: bool,
}

/// About 3.2e9 addresses: 11 s on a T1200 laptop GPU. Smaller launches keep it less busy.
pub const SEARCH: Size = Size { groups: 2048, iters: 8, stop_on_hit: true };

/// Candidate `which` (as in `glv::recover_scalar`) of the point `(base + offset)·G`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub offset: u64,
    pub which: u32,
    _pad: u32,
}

/// `point` in vanity.cl: x and y as little-endian limbs.
type Point = [[u64; 4]; 2];

fn points(run: Vec<Affine>) -> Vec<Point> {
    run.iter().map(|p| [limbs(&p.x), limbs(&p.y)]).collect()
}

/// A device id that can move to its search thread.
#[derive(Clone, Copy)]
pub struct DeviceId(cl_device_id);
// SAFETY: an OpenCL device id is a handle any thread may use.
unsafe impl Send for DeviceId {}

/// Every OpenCL GPU and its name; empty without an OpenCL driver.
pub fn devices() -> Vec<(DeviceId, String)> {
    let ids = get_all_devices(CL_DEVICE_TYPE_GPU).unwrap_or_default();
    ids.into_iter().map(|id| (DeviceId(id), Device::new(id).name().unwrap_or_default())).collect()
}

pub struct Gpu {
    size: Size,
    kernel: Kernel,
    queue: CommandQueue,
    /// Reads `progress` while the kernel runs on `queue`.
    side_queue: CommandQueue,
    centers: Buffer<Point>,
    table: Buffer<Point>,
    item_offsets: Buffer<Point>,
    hits: Buffer<Hit>,
    hit_count: Buffer<u32>,
    progress: Buffer<u32>,
}

// SAFETY of the `unsafe` blocks: buffers are created with the length they are read, written
// and indexed with, transfers block, and the kernel arguments match `vanity_kernel`.
impl Gpu {
    pub fn new(DeviceId(device): DeviceId, size: Size) -> Result<Self> {
        let context = Context::from_device(&Device::new(device))?;
        let program = build(&context, SOURCE, size)?;
        let new_queue = || unsafe { CommandQueue::create_with_properties(&context, device, 0, 0) };
        let queue = new_queue()?;
        let item = times_g(size.iters * BATCH);
        // Entry 0 is unused: that item starts at its group's centre.
        let mut item_offsets = vec![Point::default()];
        item_offsets.extend(points(affine_run(item, item, GROUP - 1)));
        Ok(Self {
            size,
            kernel: Kernel::create(&program, "vanity_kernel")?,
            centers: buffer(&context, size.groups)?,
            table: filled(&context, &queue, &points(affine_run(times_g(1), times_g(1), BATCH)))?,
            item_offsets: filled(&context, &queue, &item_offsets)?,
            hits: buffer(&context, MAX_HITS)?,
            hit_count: buffer(&context, 1)?,
            progress: buffer(&context, 1)?,
            side_queue: new_queue()?,
            queue,
        })
    }

    /// Runs one launch and returns its hits (the first `MAX_HITS`). `walked` gets the number
    /// of addresses hashed since its last call.
    pub fn launch(&mut self, pattern: &Pattern, base: &Scalar, mut walked: impl FnMut(u64)) -> Result<Vec<Hit>> {
        let first = ProjectivePoint::GENERATOR * base + times_g(BATCH / 2);
        let group = times_g(GROUP * self.size.iters * BATCH);
        let centers = points(affine_run(first, group, self.size.groups));
        write(&self.queue, &mut self.centers, &centers)?;
        write(&self.queue, &mut self.hit_count, &[0])?;
        write(&self.queue, &mut self.progress, &[0])?;
        let event = unsafe {
            ExecuteKernel::new(&self.kernel)
                .set_arg(&self.centers)
                .set_arg(&self.table)
                .set_arg(&self.item_offsets)
                .set_arg(&self.hits)
                .set_arg(&self.hit_count)
                .set_arg(&self.progress)
                .set_arg(&pattern.gpu_words())
                .set_global_work_size(self.size.groups * GROUP)
                .set_local_work_size(GROUP)
                .enqueue_nd_range(&self.queue)?
        };
        self.queue.flush()?;
        let mut seen = 0;
        loop {
            // CL_COMPLETE is 0 and errors are negative; `finish` below reports those.
            let running = event.command_execution_status()?.0 > 0;
            let points = read(&self.side_queue, &self.progress, 1)?[0];
            walked((points - seen) as u64 * PER_POINT as u64);
            seen = points;
            if !running {
                break;
            }
            sleep(Duration::from_millis(20));
        }
        event.wait()?;
        let count = read(&self.queue, &self.hit_count, 1)?[0] as usize;
        read(&self.queue, &self.hits, count.min(MAX_HITS))
    }
}

fn build(context: &Context, source: &str, size: Size) -> Result<Program> {
    let options = format!(
        "-DBATCH={BATCH} -DITERS={} -DMAX_HITS={MAX_HITS} -DSTOP_ON_HIT={}",
        size.iters, size.stop_on_hit as u8
    );
    Ok(Program::create_and_build_from_source(context, source, &options)?)
}

fn buffer<T>(context: &Context, len: usize) -> Result<Buffer<T>> {
    Ok(unsafe { Buffer::create(context, CL_MEM_READ_WRITE, len, null_mut())? })
}

fn filled<T>(context: &Context, queue: &CommandQueue, data: &[T]) -> Result<Buffer<T>> {
    let mut buffer = buffer(context, data.len())?;
    write(queue, &mut buffer, data)?;
    Ok(buffer)
}

fn write<T>(queue: &CommandQueue, buffer: &mut Buffer<T>, data: &[T]) -> Result<()> {
    unsafe { queue.enqueue_write_buffer(buffer, CL_BLOCKING, 0, data, &[])? };
    Ok(())
}

fn read<T: Copy + Default>(queue: &CommandQueue, buffer: &Buffer<T>, len: usize) -> Result<Vec<T>> {
    let mut data = vec![T::default(); len];
    if len > 0 {
        unsafe { queue.enqueue_read_buffer(buffer, CL_BLOCKING, 0, &mut data, &[])? };
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_from_keccak;
    use crate::ec_walk::FieldElement;
    use crate::glv::{GlvWalk, P, ScalarWalk, from_limbs};
    use crate::pattern::checksummed;

    const SMALL: Size = Size { groups: 2, iters: 2, stop_on_hit: false };

    /// The first GPU; the tests pass without one.
    fn gpu() -> Option<DeviceId> {
        let Some((device, name)) = devices().into_iter().next() else {
            eprintln!("no GPU: skipped");
            return None;
        };
        eprintln!("testing on {name}");
        Some(device)
    }

    /// A launch reports exactly the matches a CPU walk of the same points finds, for
    /// prefixes, suffixes, both, letter case and a whole address.
    #[test]
    fn launch_finds_what_the_cpu_walk_finds() {
        let Some(device) = gpu() else { return };
        let mut gpu = Gpu::new(device, SMALL).unwrap();
        let base = Scalar::from(0x1111_2222_3333_4444u64) * Scalar::from(0x5555_6666_7777_8888u64);
        let mut walk = ScalarWalk::new(&[ProjectivePoint::GENERATOR * base]);
        let total = SMALL.groups * GROUP * SMALL.iters * BATCH;
        let mut addrs = Vec::with_capacity(total * PER_POINT);
        for offset in (0..total).step_by(crate::ec_walk::BATCH) {
            walk.next_hashes(|_, i, which, hash| {
                addrs.push((Hit { offset: (offset + i) as u64, which: which as u32, _pad: 0 }, address_from_keccak(hash)));
                false
            });
        }
        assert_eq!(addrs.len(), total * PER_POINT);
        let whole = checksummed(&addrs[total].1);
        for (start, end, case) in [
            ("abc", "", false), ("", "0f7", false), ("d", "1e", false), ("aB1", "", true), ("", "1Cd", true),
            ("Da", "e", true), (&whole[2..], "", true), (&whole[2..12], &whole[12..], true),
        ] {
            let pattern = Pattern::new(start, end, case).unwrap();
            let mut want: Vec<Hit> = addrs.iter().filter(|(_, a)| pattern.matches(a)).map(|(h, _)| *h).collect();
            let mut walked = 0;
            let mut got = gpu.launch(&pattern, &base, |n| walked += n).unwrap();
            want.sort();
            got.iter_mut().for_each(|h| h._pad = 0);
            got.sort();
            assert!(!want.is_empty() && want.len() < MAX_HITS, "{} hits", want.len());
            assert_eq!(got, want, "{start}…{end} case {case}");
            assert_eq!(walked, addrs.len() as u64);
        }
    }

    /// Field ops against k256, on carry and reduction edge cases and random values.
    #[test]
    fn field_ops_match_k256() {
        const KERNEL: &str = "
            __kernel void t_field(__global const fe *a, __global const fe *b, __global fe *out) {
                size_t i = get_global_id(0);
                out[4*i] = fe_mul(a[i], b[i]); out[4*i+1] = fe_add(a[i], b[i]);
                out[4*i+2] = fe_sub(a[i], b[i]); out[4*i+3] = fe_inv(a[i]);
            }";
        let Some(DeviceId(device)) = gpu() else { return };
        let context = Context::from_device(&Device::new(device)).unwrap();
        let queue = unsafe { CommandQueue::create_with_properties(&context, device, 0, 0).unwrap() };
        let mut values: Vec<[u64; 4]> = Vec::new();
        for d in 1..8 {
            values.push([P[0] - d, P[1], P[2], P[3]]);
            values.push([d - 1, 0, 0, 0]);
            values.push([u64::MAX, u64::MAX, u64::MAX, u64::MAX >> d]);
            values.push([u64::MAX << 32, d, u64::MAX << 32, 0xffff_ffff >> d]);
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        values.extend((0..200).map(|_| {
            core::array::from_fn(|k| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if k == 3 { state >> 1 } else { state }
            })
        }));
        let (a, b): (Vec<_>, Vec<_>) = values.iter().flat_map(|a| values.iter().map(move |b| (*a, *b))).unzip();
        let program = build(&context, &format!("{SOURCE}{KERNEL}"), SMALL).unwrap();
        let kernel = Kernel::create(&program, "t_field").unwrap();
        let out: Buffer<[u64; 4]> = buffer(&context, 4 * a.len()).unwrap();
        let (da, db) = (filled(&context, &queue, &a).unwrap(), filled(&context, &queue, &b).unwrap());
        unsafe {
            let mut run = ExecuteKernel::new(&kernel);
            run.set_arg(&da).set_arg(&db).set_arg(&out).set_global_work_size(a.len());
            run.enqueue_nd_range(&queue).unwrap().wait().unwrap();
        }
        let out = read(&queue, &out, 4 * a.len()).unwrap();
        for (i, got) in out.chunks(4).enumerate() {
            let (x, y) = (from_limbs(&a[i]), from_limbs(&b[i]));
            let inv = x.invert_vartime().into_option().unwrap_or(FieldElement::ZERO);
            assert_eq!(got, [x * y, x + y, x - y, inv].map(|f| limbs(&f)), "{:x?} {:x?}", a[i], b[i]);
        }
    }
}
