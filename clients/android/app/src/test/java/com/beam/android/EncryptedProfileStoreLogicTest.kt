package com.beam.android.storage

import java.io.IOException
import java.security.InvalidKeyException
import java.security.KeyStoreException
import java.security.ProviderException
import javax.crypto.BadPaddingException
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EncryptedProfileStoreLogicTest {

    @Test
    fun `transient Keystore errors are not classified as permanent corruption`() {
        assertFalse(EncryptedProfileStore.isPermanentCorruption(KeyStoreException("TEE busy")))
        assertFalse(EncryptedProfileStore.isPermanentCorruption(ProviderException("KeyMint transient")))
        assertFalse(EncryptedProfileStore.isPermanentCorruption(IOException("disk busy")))
        // InvalidKeyException also covers permanent invalidation, which is
        // matched by type before this fallback.
        assertFalse(EncryptedProfileStore.isPermanentCorruption(InvalidKeyException("key busy")))
    }

    @Test
    fun `corrupt ciphertext and JSON errors are classified as permanent corruption`() {
        // BadPaddingException also covers its AEADBadTagException subclass.
        assertTrue(EncryptedProfileStore.isPermanentCorruption(BadPaddingException("bad tag")))
        assertTrue(EncryptedProfileStore.isPermanentCorruption(IllegalArgumentException("ciphertext too short")))
        assertTrue(EncryptedProfileStore.isPermanentCorruption(JSONException("malformed json")))
    }

    @Test
    fun `parseProfiles skips malformed entries with blank id or uri`() {
        val arr = JSONArray()
            .put(JSONObject().put("id", "").put("uri", "beam2://valid"))
            .put(JSONObject().put("id", "p1").put("uri", "   "))
            .put(
                JSONObject()
                    .put("id", "p2")
                    .put("name", "Good")
                    .put("uri", "beam2://key@1.2.3.4:8443")
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 443)
                    .put("created_at_ms", 123L),
            )
        val payload = JSONObject().put("profiles", arr)
        val parsed = EncryptedProfileStore.parseProfiles(payload)
        assertEquals(1, parsed.size)
        assertEquals("p2", parsed[0].id)
        assertEquals("Good", parsed[0].name)
    }

    @Test
    fun `parseProfilesWithActiveId returns profiles and active id in one pass`() {
        val arr = JSONArray().put(
            JSONObject()
                .put("id", "p1")
                .put("name", "One")
                .put("uri", "beam2://key@1.2.3.4:8443")
                .put("server_host", "1.2.3.4")
                .put("server_port", 443)
                .put("created_at_ms", 10L),
        )
        val payload = JSONObject().put("profiles", arr).put("active_id", "p1")
        val (profiles, activeId) = EncryptedProfileStore.parseProfilesWithActiveId(payload)
        assertEquals(1, profiles.size)
        assertEquals("p1", activeId)
    }

    @Test
    fun `resolveActiveIdAfterSave activates saved profile only when none is active`() {
        val ids = setOf("existing", "p1", "p2")
        assertEquals("p1", EncryptedProfileStore.resolveActiveIdAfterSave(null, "p1", ids))
        assertEquals("p1", EncryptedProfileStore.resolveActiveIdAfterSave("   ", "p1", ids))
        assertEquals(
            "existing",
            EncryptedProfileStore.resolveActiveIdAfterSave("existing", "p2", ids),
        )
    }

    @Test
    fun `resolveActiveIdAfterSave replaces a dangling active id`() {
        // The stored active id pointed at a profile that is already gone; the
        // freshly saved profile must become active instead of leaving a hole.
        assertEquals(
            "p2",
            EncryptedProfileStore.resolveActiveIdAfterSave("deleted", "p2", setOf("p2")),
        )
    }

    @Test
    fun `active profile persist rejects stale overwrite`() {
        // Explicit connect A was accepted while A was active; user later selects B.
        assertFalse(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "B",
                expectedActiveId = "A",
                allowActiveProfileSwitch = true,
            ),
        )
        // Explicit connect captured no active profile; B appeared before persist.
        assertFalse(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "B",
                expectedActiveId = null,
                allowActiveProfileSwitch = true,
            ),
        )
        // Auto-retry/background connect of A must never replace selected B.
        assertFalse(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "B",
                expectedActiveId = "B",
                allowActiveProfileSwitch = false,
            ),
        )
    }

    @Test
    fun `active profile persist allows empty or matching active profile`() {
        assertTrue(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = null,
                expectedActiveId = null,
                allowActiveProfileSwitch = true,
            ),
        )
        assertTrue(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = null,
                expectedActiveId = null,
                allowActiveProfileSwitch = false,
            ),
        )
        assertTrue(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "A",
                expectedActiveId = "A",
                allowActiveProfileSwitch = true,
            ),
        )
        assertTrue(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "A",
                expectedActiveId = "A",
                allowActiveProfileSwitch = false,
            ),
        )
        // Explicit user connect may switch an unchanged selection from B to A.
        assertTrue(
            EncryptedProfileStore.shouldPersistActiveProfileId(
                "A",
                diskActiveId = "B",
                expectedActiveId = "B",
                allowActiveProfileSwitch = true,
            ),
        )
    }

    @Test
    fun `parseProfiles rejects legacy entries and accepts beam2 profiles`() {
        val legacyScheme = "vle" + "ss://uuid@1.2.3.4:443"
        val arr = JSONArray()
            .put(
                JSONObject()
                    .put("id", "legacy-entry")
                    .put("name", "Old")
                    .put("uri", legacyScheme)
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 443)
                    .put("created_at_ms", 1L),
            )
            .put(
                JSONObject()
                    .put("id", "legacy-beam2")
                    .put("name", "V2")
                    .put("uri", "beam2://key@1.2.3.4:8443?sni=whatsapp.net&name=v2")
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 8443)
                    .put("created_at_ms", 2L),
            )
            .put(
                JSONObject()
                    .put("id", "stored-kind")
                    .put("name", "Stored")
                    .put("uri", "beam2://key@1.2.3.4:8443")
                    .put("kind", "beam2")
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 8443)
                    .put("created_at_ms", 3L),
            )
        val parsed = EncryptedProfileStore.parseProfiles(JSONObject().put("profiles", arr))
        assertEquals(2, parsed.size)
        assertEquals("legacy-beam2", parsed[0].id)
        assertEquals(ProfileKind.BEAM2, parsed[0].kind)
        assertEquals("stored-kind", parsed[1].id)
        assertEquals(ProfileKind.BEAM2, parsed[1].kind)
    }

    @Test
    fun `parseProfilesWithActiveId clears active id of a filtered legacy profile`() {
        val arr = JSONArray()
            .put(
                JSONObject()
                    .put("id", "legacy")
                    .put("name", "Legacy")
                    .put("uri", "vless://old@1.2.3.4:443")
                    .put("kind", "vless")
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 443)
                    .put("created_at_ms", 1L),
            )
            .put(
                JSONObject()
                    .put("id", "beam")
                    .put("name", "Beam")
                    .put("uri", "beam2://key@1.2.3.4:8443")
                    .put("kind", "beam2")
                    .put("server_host", "1.2.3.4")
                    .put("server_port", 8443)
                    .put("created_at_ms", 2L),
            )
        val stale = JSONObject().put("profiles", arr).put("active_id", "legacy")
        val (profiles, activeId) = EncryptedProfileStore.parseProfilesWithActiveId(stale)
        assertEquals(listOf("beam"), profiles.map { it.id })
        assertNull(activeId)
        assertNull(EncryptedProfileStore.activeIdOf(stale))

        val valid = JSONObject().put("profiles", arr).put("active_id", "beam")
        assertEquals("beam", EncryptedProfileStore.activeIdOf(valid))
    }

    @Test
    fun `serializeProfilesWithActiveId round trips beam2 profiles`() {
        val profiles = listOf(
            BeamProfile("p1", "V1", "beam2://key@1.1.1.1:8443", "1.1.1.1", 8443, 1L),
            BeamProfile(
                "p2",
                "V2",
                "beam2://key@2.2.2.2:8443?sni=whatsapp.net&name=v2",
                "2.2.2.2",
                8443,
                2L,
                ProfileKind.BEAM2,
            ),
        )
        val payload = EncryptedProfileStore.serializeProfilesWithActiveId(profiles, "p2")
        val (parsed, activeId) = EncryptedProfileStore.parseProfilesWithActiveId(
            JSONObject(payload.toString()),
        )
        assertEquals("p2", activeId)
        assertEquals(listOf(ProfileKind.BEAM2, ProfileKind.BEAM2), parsed.map { it.kind })
        assertEquals(profiles, parsed)
    }

    @Test
    fun `renameProfileInList updates name in place without reordering`() {
        val profiles = listOf(
            BeamProfile("p1", "First", "beam2://key@1.1.1.1:8443", "1.1.1.1", 8443, 1L),
            BeamProfile("p2", "Second", "beam2://key@2.2.2.2:8443", "2.2.2.2", 8443, 2L),
            BeamProfile("p3", "Third", "beam2://key@3.3.3.3:8443", "3.3.3.3", 8443, 3L),
        )
        val updated = EncryptedProfileStore.renameProfileInList(profiles, "p1", "Renamed")
        assertEquals(listOf("p1", "p2", "p3"), updated?.map { it.id })
        assertEquals("Renamed", updated?.get(0)?.name)
        assertEquals("Second", updated?.get(1)?.name)
        assertEquals("Third", updated?.get(2)?.name)
    }

    @Test
    fun `renameProfileInList returns null when profile was already deleted`() {
        val profiles = listOf(
            BeamProfile("p2", "Second", "beam2://key@2.2.2.2:8443", "2.2.2.2", 8443, 2L),
        )
        assertNull(EncryptedProfileStore.renameProfileInList(profiles, "p1", "Ghost"))
    }
}
