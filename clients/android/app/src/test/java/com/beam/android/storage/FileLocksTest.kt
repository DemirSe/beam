package com.beam.android.storage

import java.io.File
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class FileLocksTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun `jvmMutexFor returns distinct monitors for unrelated lock files`() {
        val profiles = File(tmp.root, "profiles.lock")
        val settings = File(tmp.root, "settings.lock")
        assertSame(jvmMutexFor(profiles), jvmMutexFor(File(tmp.root, "./profiles.lock")))
        assertNotSame(jvmMutexFor(profiles), jvmMutexFor(settings))
    }
}
