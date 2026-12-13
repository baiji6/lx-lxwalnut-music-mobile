//! JNI entry points for `com.lxwalnut.music.mobile.amdecrypt.AmDecryptModule`.
//!
//! The heavy work runs entirely in Rust: read the downloaded fMP4, decrypt every
//! sample with the prefetch / song templates, then rebuild a progressive MP4.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use jni::objects::{JClass, JString};
use jni::sys::jint;
use jni::JNIEnv;

use crate::decrypt::decrypt_to_progressive;
use crate::template::template_from_json;

static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

fn remember_error(msg: impl Into<String>) -> jint {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = Some(msg.into());
    }
    1
}

fn java_string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
    env.get_string(value)
        .map(|s| s.into())
        .map_err(|e| format!("invalid Java string: {e}"))
}

#[no_mangle]
pub extern "system" fn Java_com_lxwalnut_music_mobile_amdecrypt_AmDecryptModule_nativeGetLastError(
    env: JNIEnv,
    _class: JClass,
) -> jni::sys::jstring {
    let msg = LAST_ERROR
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
        .unwrap_or_default();
    env.new_string(msg)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_lxwalnut_music_mobile_amdecrypt_AmDecryptModule_nativeDecryptFmp4(
    mut env: JNIEnv,
    _class: JClass,
    input: JString,
    output: JString,
    prefetch_json: JString,
    song_json: JString,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let input = java_string(&mut env, &input)?;
        let output = java_string(&mut env, &output)?;
        let prefetch_json = java_string(&mut env, &prefetch_json)?;
        let song_json = java_string(&mut env, &song_json)?;

        let prefetch = template_from_json(&prefetch_json)
            .map_err(|e| format!("prefetch template invalid: {e}"))?;
        let song =
            template_from_json(&song_json).map_err(|e| format!("song template invalid: {e}"))?;

        let mut data = fs::read(&input).map_err(|e| format!("read input failed: {e}"))?;
        let mp4 = decrypt_to_progressive(&mut data, &prefetch, &song).map_err(|e| e.to_string())?;
        drop(data);

        let tmp = format!("{output}.tmp");
        fs::write(&tmp, &mp4).map_err(|e| format!("write output failed: {e}"))?;
        fs::rename(&tmp, &output).map_err(|e| format!("rename output failed: {e}"))?;
        Ok(())
    }));

    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => remember_error(e),
        Err(_) => remember_error("native decrypt panicked"),
    }
}
