//! JNI shell: string-in/string-out over `engine`. Raw JNI table calls keep
//! the dependency surface at zero; indices are stable JNI spec constants.
#![deny(unsafe_code)]

mod engine;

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
    let cs = CString::new(s).unwrap_or_else(|_| CString::new("error").unwrap());
    // SAFETY: cs is NUL-terminated and lives across the call.
    unsafe {
        let f: extern "C" fn(JNIEnv, *const c_char) -> JString = table_fn(env, NEW_STRING_UTF);
        f(env, cs.as_ptr())
    }
}

#[allow(unsafe_code)]
fn from_jstring(env: JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    // SAFETY: s is a Java String; chars are released before returning.
    unsafe {
        let get: extern "C" fn(JNIEnv, JString, *mut u8) -> *const c_char =
            table_fn(env, GET_STRING_UTF_CHARS);
        let release: extern "C" fn(JNIEnv, JString, *const c_char) =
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

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn Java_id_zeroweft_app_Native_enroll(
    env: JNIEnv,
    _cls: JClass,
    uri: JString,
    dir: JString,
) -> JString {
    let uri = from_jstring(env, uri);
    let dir = from_jstring(env, dir);
    wrap(env, engine::enroll(&uri, Path::new(&dir)))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn Java_id_zeroweft_app_Native_localInfo(
    env: JNIEnv,
    _cls: JClass,
    dir: JString,
) -> JString {
    let dir = from_jstring(env, dir);
    wrap(env, engine::local_info(Path::new(&dir)))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn Java_id_zeroweft_app_Native_start(
    env: JNIEnv,
    _cls: JClass,
    dir: JString,
    tun_fd: i32,
) -> JString {
    let dir = from_jstring(env, dir);
    wrap(env, engine::start(Path::new(&dir), tun_fd))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn Java_id_zeroweft_app_Native_stop(env: JNIEnv, _cls: JClass) -> JString {
    wrap(env, engine::stop())
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn Java_id_zeroweft_app_Native_status(env: JNIEnv, _cls: JClass) -> JString {
    to_jstring(env, &engine::status())
}
