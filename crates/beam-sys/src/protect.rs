//! Cached `VpnService.protect(int)` call for the Android engine.
//!
//! The JNI lookup by name and signature is done once per engine start; every
//! upstream dial then reuses the cached `JMethodID`. Linked on Linux too so
//! host unit tests build, but only called on Android.

use jni::JNIEnv;
use jni::errors::Result as JniResult;
use jni::objects::{GlobalRef, JMethodID};
use jni::signature::{Primitive, ReturnType};
use jni::sys::{jint, jvalue};

/// `VpnService.protect(int)` resolved once per engine start.
///
/// A `JMethodID` is VM-global and `Send + Sync`, so one lookup replaces a
/// name/signature lookup on every upstream dial. The cache *owns* a clone of
/// the service's [`GlobalRef`], so the receiver object (and its class) stay
/// alive for the cache's whole lifetime, and `call` can only ever invoke the
/// method on the exact object it was resolved on: no caller-supplied
/// receiver can be substituted for a mismatched one.
pub struct CachedProtect {
    method: JMethodID,
    service: GlobalRef,
}

impl CachedProtect {
    /// Resolves `protect(int)` on the class of `service`, retaining a clone
    /// of `service`'s global reference for the cache's lifetime.
    pub fn lookup(env: &mut JNIEnv, service: &GlobalRef) -> JniResult<Self> {
        let class = env.get_object_class(service.as_obj())?;
        let method = env.get_method_id(class, "protect", "(I)Z")?;
        Ok(Self {
            method,
            service: service.clone(),
        })
    }

    /// Calls the retained service's `protect(fd)`, returning the boolean
    /// result. The receiver is the [`GlobalRef`] stored by [`lookup`]; the
    /// caller supplies only the descriptor and a calling-thread `env`, which
    /// the `jni` crate's typed `JNIEnv` already ties to an attached thread.
    pub fn call(&self, env: &mut JNIEnv, fd: jint) -> JniResult<bool> {
        let args = [jvalue { i: fd }];
        // SAFETY: `method` was resolved by `lookup` on this exact stored
        // object's class with signature `(I)Z`, so the method id, the
        // single `int` argument, and the boolean return all match the
        // receiver. The stored `GlobalRef` is owned by `self`, so the
        // service object and its class cannot be collected or replaced
        // while the cache is used, and no other receiver can be passed in.
        // `env` is a `JNIEnv` for the calling (attached) thread, as the
        // `jni` crate requires for any call through it.
        let value = unsafe {
            env.call_method_unchecked(
                self.service.as_obj(),
                self.method,
                ReturnType::Primitive(Primitive::Boolean),
                &args,
            )?
        };
        value.z()
    }
}
