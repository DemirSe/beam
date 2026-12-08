//! Cached `VpnService.protect(int)` call for the Android engine.
//!
//! The JNI lookup by name and signature is done once per engine start; every
//! upstream dial then reuses the cached `JMethodID`. Linked on Linux too so
//! host unit tests build, but only called on Android.

use jni::JNIEnv;
use jni::errors::Result as JniResult;
use jni::objects::{JMethodID, JObject};
use jni::signature::{Primitive, ReturnType};
use jni::sys::{jint, jvalue};

/// `VpnService.protect(int)` resolved once per engine start.
///
/// A `JMethodID` is VM-global and `Send + Sync`, so one lookup replaces a
/// name/signature lookup on every upstream dial.
pub struct CachedProtect {
    method: JMethodID,
}

impl CachedProtect {
    /// Resolves `protect(int)` on the class of `service`.
    pub fn lookup(env: &mut JNIEnv, service: &JObject) -> JniResult<Self> {
        let class = env.get_object_class(service)?;
        let method = env.get_method_id(class, "protect", "(I)Z")?;
        Ok(Self { method })
    }

    /// Calls `service.protect(fd)`, returning the boolean result.
    pub fn call(&self, env: &mut JNIEnv, service: &JObject, fd: jint) -> JniResult<bool> {
        let args = [jvalue { i: fd }];
        // SAFETY: `method` was resolved by `lookup` on this exact object's
        // class with signature `(I)Z`, so the id, the single `int` argument,
        // and the boolean return match. The caller's global reference keeps
        // the service object (and therefore its class) alive for the whole
        // cache lifetime, and `env` is attached to the calling thread.
        let value = unsafe {
            env.call_method_unchecked(
                service,
                self.method,
                ReturnType::Primitive(Primitive::Boolean),
                &args,
            )?
        };
        value.z()
    }
}
