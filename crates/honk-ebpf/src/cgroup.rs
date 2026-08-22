//! Cgroup programs for cookie-to-pid mapping.
//! Ported from daed/wing/dae-core/control/kern/tproxy.c.

use crate::log_shim::*;
use aya_ebpf::{
    helpers::{bpf_probe_read_kernel, bpf_probe_read_user_str_bytes},
    macros::{cgroup_sock, cgroup_sock_addr},
    programs::{SockAddrContext, SockContext},
};
use aya_ebpf_bindings::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_socket_cookie,
    bpf_ktime_get_ns, bpf_loop,
};
use core::{ffi::c_void, mem};
use honk_ebpf_common::{TASK_COMM_LEN, conn::BpfStatsKey, redirect_need::PIDName};

use crate::{
    contrack::AUXILIARY_MAP_REFRESH_INTERVAL_NS,
    maps::{COOKIE_PID_MAP, PARAM, increment_bpf_stat},
};

/// Cgroup program verdict: allow the operation.
const CGROUP_ALLOW: i32 = 1;

const MAX_ARG_LEN: usize = 128;

#[repr(C)]
struct GetRealCommCtx {
    arg_buf: *mut u8,
    l: u8,
}

extern "C" fn get_real_comm_loop_cb(index: u32, data: *mut c_void) -> i32 {
    let ctx = unsafe { &mut *(data as *mut GetRealCommCtx) };
    if index >= MAX_ARG_LEN as u32 {
        return 1;
    }

    let index = index as usize;
    let byte = unsafe { *ctx.arg_buf.add(index) };
    if byte == b'/' {
        ctx.l = index as u8 + 1;
    }
    if byte == b' ' || byte == 0 {
        unsafe { *ctx.arg_buf.add(index) = 0 };
        return 1;
    }
    0
}

#[inline(always)]
fn get_current_comm(pid_pname: &mut PIDName) {
    let ret = unsafe {
        bpf_get_current_comm(
            pid_pname.pname.as_mut_ptr() as *mut aya_ebpf_cty::c_void,
            TASK_COMM_LEN as u32,
        )
    };
    if ret != 0 {
        pid_pname.pname[0] = 0;
    }
}

#[inline(always)]
fn read_kernel_u64(address: u64) -> Result<u64, i32> {
    unsafe { bpf_probe_read_kernel(address as *const u64) }
}

/// Populate a `PIDName` with the command name from argv[0] and its TGID.
#[inline(always)]
fn get_pid_pname(pid_pname: &mut PIDName) -> i32 {
    let pid_tgid = unsafe { bpf_get_current_pid_tgid() };
    pid_pname.last_seen_ns = unsafe { bpf_ktime_get_ns() };
    pid_pname.pid = (pid_tgid >> 32) as u32;

    let param = PARAM.load();
    if param.has_bpf_get_current_task == 0 {
        get_current_comm(pid_pname);
        return 0;
    }

    let task = unsafe { bpf_get_current_task() };
    let mm = match read_kernel_u64(task.wrapping_add(param.task_mm_offset as u64)) {
        Ok(mm) if mm != 0 => mm,
        Ok(_) => return -1,
        Err(error) => return error,
    };
    let arg_start = match read_kernel_u64(mm.wrapping_add(param.mm_arg_start_offset as u64)) {
        Ok(arg_start) if arg_start != 0 => arg_start,
        Ok(_) => return -1,
        Err(error) => return error,
    };

    let mut arg_buf = [0u8; MAX_ARG_LEN];
    if unsafe { bpf_probe_read_user_str_bytes(arg_start as *const u8, &mut arg_buf) }.is_err() {
        return -1;
    }

    let mut ctx = GetRealCommCtx {
        arg_buf: arg_buf.as_mut_ptr(),
        l: 0,
    };
    let ret = unsafe {
        bpf_loop(
            MAX_ARG_LEN as u32,
            get_real_comm_loop_cb as *mut c_void,
            &mut ctx as *mut _ as *mut c_void,
            0,
        )
    };
    if ret < 0 {
        return ret as i32;
    }

    let offset = u32::from(ctx.l);
    // Bound the stack offset before forming the variable-index read.
    if offset >= MAX_ARG_LEN as u32 {
        return 0;
    }
    let mut i = 0u32;
    while i < (TASK_COMM_LEN - 1) as u32 {
        let source = offset + i;
        if source < MAX_ARG_LEN as u32 && arg_buf[source as usize] != 0 {
            pid_pname.pname[i as usize] = arg_buf[source as usize];
            i += 1;
        } else {
            break;
        }
    }
    pid_pname.pname[TASK_COMM_LEN - 1] = 0;
    0
}

/// Create or update cookie-to-pid mapping.
#[inline(always)]
fn update_map_elem_by_cookie(cookie: u64) -> i32 {
    if cookie == 0 {
        return 0;
    }

    if let Some(ptr) = COOKIE_PID_MAP.get_ptr_mut(cookie) {
        let now = unsafe { bpf_ktime_get_ns() };
        let entry = unsafe { &mut *ptr };
        if now.wrapping_sub(entry.last_seen_ns) >= AUXILIARY_MAP_REFRESH_INTERVAL_NS {
            entry.last_seen_ns = now;
        }
        return 0;
    }

    let mut val: PIDName = unsafe { mem::zeroed() };
    let ret = get_pid_pname(&mut val);

    if ret != 0 {
        return ret;
    }

    match COOKIE_PID_MAP.insert(cookie, val, 0u64) {
        Ok(_) => {
            info!((), target: "honk", "setup_mapping: cookie={} pid={}", cookie, val.pid);
            0
        }
        Err(_) => {
            // Fallback: only write pid to avoid loop due to dae packets
            let mut fallback: PIDName = unsafe { mem::zeroed() };
            fallback.last_seen_ns = unsafe { bpf_ktime_get_ns() };
            fallback.pid = (unsafe { bpf_get_current_pid_tgid() } >> 32) as u32;
            if COOKIE_PID_MAP.insert(cookie, fallback, 0u64).is_err() {
                increment_bpf_stat(BpfStatsKey::CookiePidInsertFailure);
            }
            -1
        }
    }
}

#[cgroup_sock(sock_create)]
pub fn tproxy_wan_cg_sock_create(ctx: SockContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock as *mut aya_ebpf_cty::c_void) };
    update_map_elem_by_cookie(cookie);
    CGROUP_ALLOW
}

#[cgroup_sock(sock_release)]
pub fn tproxy_wan_cg_sock_release(ctx: SockContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock as *mut aya_ebpf_cty::c_void) };
    if cookie != 0 {
        let _ = COOKIE_PID_MAP.remove(cookie);
    }
    CGROUP_ALLOW
}

#[cgroup_sock_addr(connect4)]
pub fn tproxy_wan_cg_connect4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut aya_ebpf_cty::c_void) };
    update_map_elem_by_cookie(cookie);
    CGROUP_ALLOW
}

#[cgroup_sock_addr(connect6)]
pub fn tproxy_wan_cg_connect6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut aya_ebpf_cty::c_void) };
    update_map_elem_by_cookie(cookie);
    CGROUP_ALLOW
}

#[cgroup_sock_addr(sendmsg4)]
pub fn tproxy_wan_cg_sendmsg4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut aya_ebpf_cty::c_void) };
    update_map_elem_by_cookie(cookie);
    CGROUP_ALLOW
}

#[cgroup_sock_addr(sendmsg6)]
pub fn tproxy_wan_cg_sendmsg6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut aya_ebpf_cty::c_void) };
    update_map_elem_by_cookie(cookie);
    CGROUP_ALLOW
}
