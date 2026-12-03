package com.beam.android.storage

import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.ConcurrentHashMap

// FileLock throws OverlappingFileLockException when two threads of this
// process lock the same file concurrently. A per-path JVM monitor queues
// same-file threads without serializing unrelated stores (profiles vs settings).
private val jvmLockMutexes = ConcurrentHashMap<String, Any>()

internal fun jvmMutexFor(lockFile: File): Any {
    val key = runCatching { lockFile.canonicalPath }.getOrElse { lockFile.absolutePath }
    return jvmLockMutexes.computeIfAbsent(key) { Any() }
}

/**
 * Cross-process mutex for a store file. The UI and `:vpn` are separate
 * processes, so a `synchronized` block alone is not enough.
 */
internal fun <T> withFileLock(lockFile: File, block: () -> T): T = synchronized(jvmMutexFor(lockFile)) {
    lockFile.parentFile?.mkdirs()
    RandomAccessFile(lockFile, "rw").use { raf ->
        val lock = raf.channel.lock()
        try {
            block()
        } finally {
            lock.release()
        }
    }
}
