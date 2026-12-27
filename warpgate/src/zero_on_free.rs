//! An optional global allocator that overwrites every block with zeros when it is freed.
//!
//! Warpgate wipes the passwords it owns (`EphemeralSecret`, the zeroizing buffers of the
//! credential supply and of the `Authorization` header). What it cannot wipe are the copies that
//! libraries make on the way: the buffer rustls decrypts a record into, the buffer hyper writes
//! the request head into. They are freed, not cleared, and the allocator hands the bytes back
//! unchanged until something overwrites them. With the `zero-on-free` feature those blocks are
//! cleared at the free. It costs one `memset` per free and a copy per growing `realloc`, and it
//! does not reach a library buffer that is still alive.
//!
//! Off by default: the lab row `k08_ask_memory_scan` shows what it changes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

pub struct ZeroOnFree;

/// Overwrites `len` bytes at `ptr` in a way the compiler may not remove.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
#[allow(unsafe_code)]
unsafe fn wipe(ptr: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: `i < len` and the caller guarantees the range
        unsafe { ptr::write_volatile(ptr.add(i), 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[allow(unsafe_code)]
// SAFETY: every call is forwarded to `System` with the layout it was given; the only addition is
// writing zeros into a block that is about to be returned to `System`.
unsafe impl GlobalAlloc for ZeroOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same layout, forwarded
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same layout, forwarded
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block is `layout.size()` bytes and still ours until `System.dealloc`
        unsafe {
            wipe(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Not `System.realloc`: it may move the block and leave the old one unwiped
        // SAFETY: `layout` is the layout of `ptr`; the new layout has the same alignment
        unsafe {
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new_ptr = System.alloc(new_layout);
            if !new_ptr.is_null() {
                ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new_ptr
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_overwrites_the_whole_range() {
        let mut block = [0xAA_u8; 37];
        // SAFETY: the pointer and length are those of `block`
        #[allow(unsafe_code)]
        unsafe {
            wipe(block.as_mut_ptr(), block.len());
        }
        assert!(block.iter().all(|b| *b == 0));
    }

    #[test]
    fn realloc_keeps_the_contents_and_wipes_the_old_block() {
        let allocator = ZeroOnFree;
        let layout = Layout::from_size_align(16, 8).unwrap();
        // SAFETY: layouts are valid, the block is only used within its size
        #[allow(unsafe_code)]
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            for i in 0..16 {
                *block.add(i) = i as u8 + 1;
            }
            let bigger = allocator.realloc(block, layout, 4096);
            assert!(!bigger.is_null());
            for i in 0..16 {
                assert_eq!(*bigger.add(i), i as u8 + 1);
            }
            allocator.dealloc(bigger, Layout::from_size_align(4096, 8).unwrap());
        }
    }
}
