//! JNI shell: string-in/string-out over `engine`. Raw JNI table calls keep
//! the dependency surface at zero; indices are stable JNI spec constants.
#![deny(unsafe_code)]

mod engine;
mod fd_tun;

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;

type JNIEnv = *mut c_void;
type JClass = *mut c_void;
type JString = *mut c_void;

const NEW_STRING_UTF: usize = 167;
const GET_STRING_UTF_CHARS: usize = 169;
const RELEASE_STRING_UTF_CHARS: usize = 170;

#[allow(unsafe_code)]
unsafe fn table_fn<T>(env: JNIEnv, index: usize) -> T {
    // SAFETY: env is the JNIEnv pointer handed to a native method; its
    // first word points at the JNI function table.
    unsafe {
        let table = *(env as *const *const usize);
        std::mem::transmute_copy(&*table.add(index))
    }
}

#[allow(unsafe_code)]
fn to_jstring(env: JNIEnv, s: &str) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let cs = CString::new(s).unwrap_or_else(|_| CString::new("error").unwrap());
    // SAFETY: cs is NUL-terminated and lives across the call.
    unsafe {
        let f: extern "system" fn(JNIEnv, *const c_char) -> JString = table_fn(env, NEW_STRING_UTF);
        f(env, cs.as_ptr())
    }
}

#[allow(unsafe_code)]
fn from_jstring(env: JNIEnv, s: JString) -> String {
    if env.is_null() || s.is_null() {
        return String::new();
    }
    // SAFETY: s is a Java String; chars are released before returning.
    unsafe {
        let get: extern "system" fn(JNIEnv, JString, *mut u8) -> *const c_char =
            table_fn(env, GET_STRING_UTF_CHARS);
        let release: extern "system" fn(JNIEnv, JString, *const c_char) =
            table_fn(env, RELEASE_STRING_UTF_CHARS);
        let ptr = get(env, s, std::ptr::null_mut());
        if ptr.is_null() {
            return String::new();
        }
        let out = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        release(env, s, ptr);
        out
    }
}

fn wrap(env: JNIEnv, r: Result<String, String>) -> JString {
    match r {
        Ok(s) => to_jstring(env, &s),
        Err(e) => to_jstring(env, &format!("error: {e}")),
    }
}

/// A panic must never unwind across the JNI boundary (UB / process abort).
fn guarded(env: JNIEnv, f: impl FnOnce() -> Result<String, String>) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => wrap(env, r),
        Err(_) => to_jstring(env, "error: internal panic in native engine"),
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_id_zeroweft_app_Native_enroll(
    env: JNIEnv,
    _cls: JClass,
    uri: JString,
) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let uri = from_jstring(env, uri);
    guarded(env, || engine::enroll(&uri))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_id_zeroweft_app_Native_localInfo(
    env: JNIEnv,
    _cls: JClass,
    state_json: JString,
) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let state_json = from_jstring(env, state_json);
    guarded(env, || engine::local_info(&state_json))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_id_zeroweft_app_Native_start(
    env: JNIEnv,
    _cls: JClass,
    state_json: JString,
    cache_dir: JString,
    tun_fd: i32,
) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let state_json = from_jstring(env, state_json);
    let cache_dir = from_jstring(env, cache_dir);
    guarded(env, || engine::start(&state_json, Path::new(&cache_dir), tun_fd))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_id_zeroweft_app_Native_stop(env: JNIEnv, _cls: JClass) -> JString {
    guarded(env, engine::stop)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_id_zeroweft_app_Native_status(env: JNIEnv, _cls: JClass) -> JString {
    guarded(env, || Ok(engine::status()))
}
