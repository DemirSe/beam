package com.beam.android.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import java.io.File
import java.io.FileOutputStream
import javax.crypto.BadPaddingException
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Keystore AES-256-GCM encrypted profile store (key alias `beam_profiles_v1`).
 *
 * Multi-process safe: UI and `:vpn` are separate processes, so every public
 * call holds one file lock across the whole read-modify-write, reads fresh
 * bytes from disk, and writes atomic temp-file + rename. Never caches.
 */
class EncryptedProfileStore(context: Context) {

    private val dir: File = context.filesDir
    private val dataFile = File(dir, "profiles.enc")
    private val lockFile = File(dir, "profiles.lock")

    @Synchronized
    fun listProfiles(): List<BeamProfile> = withFileLock(lockFile) { readAll() }

    @Synchronized
    fun listProfilesWithActiveId(): Pair<List<BeamProfile>, String?> = withFileLock(lockFile) {
        parseProfilesWithActiveId(readPayload())
    }

    @Synchronized
    fun getProfile(id: String): BeamProfile? =
        withFileLock(lockFile) { readAll().find { it.id == id } }

    @Synchronized
    fun saveProfile(profile: BeamProfile) = withFileLock(lockFile) {
        val payload = readPayload()
        val all = readAll(payload).filterNot { it.id == profile.id } + profile
        writeAll(all, activeIdOf(payload))
    }

    /**
     * Renames the profile with [id] in place without reordering the list or
     * resurrecting a profile that was deleted concurrently. Returns false when
     * no matching profile exists.
     */
    @Synchronized
    fun renameProfile(id: String, newName: String): Boolean = withFileLock(lockFile) {
        val payload = readPayload()
        val updated = renameProfileInList(readAll(payload), id, newName)
            ?: return@withFileLock false
        writeAll(updated, activeIdOf(payload))
        true
    }

    @Synchronized
    fun saveProfileAndActivateIfNone(profile: BeamProfile) = withFileLock(lockFile) {
        val payload = readPayload()
        val all = readAll(payload).filterNot { it.id == profile.id } + profile
        val active = resolveActiveIdAfterSave(
            activeIdOf(payload),
            profile.id,
            all.mapTo(HashSet()) { it.id },
        )
        writeAll(all, active)
    }

    @Synchronized
    fun deleteProfile(id: String) = withFileLock(lockFile) {
        val payload = readPayload()
        val all = readAll(payload).filterNot { it.id == id }
        // If the deleted profile was active (or none was set), fall back to
        // the first remaining profile so :vpn always has a valid target.
        val active = activeIdOf(payload).takeIf { it != id && all.any { p -> p.id == it } }
            ?: all.firstOrNull()?.id
        writeAll(all, active)
    }

    @Synchronized
    fun getActiveProfileId(): String? =
        withFileLock(lockFile) { activeIdOf(readPayload()) }

    @Synchronized
    fun setActiveProfileId(id: String?) = withFileLock(lockFile) {
        val payload = readPayload()
        if (activeIdOf(payload) == id) return@withFileLock
        writeAll(readAll(payload), id)
    }

    /**
     * Persists [id] as the active profile if it still exists in the store,
     * skipping re-encryption when [id] is already active.
     */
    @Synchronized
    fun setActiveProfileIdIfExists(id: String): Boolean = withFileLock(lockFile) {
        val payload = readPayload()
        val all = readAll(payload)
        if (all.none { it.id == id }) return@withFileLock false
        if (activeIdOf(payload) != id) {
            writeAll(all, id)
        }
        true
    }

    /**
     * Persists [id] as active only while it still exists, [canPersist] allows
     * the write (no newer connect generation), and the stored selection passes
     * [shouldPersistActiveProfileId]. The check and write run under one lock so
     * a superseded attempt cannot clobber a newer selection.
     */
    @Synchronized
    fun persistActiveProfileIdIfExists(
        id: String,
        expectedActiveId: String?,
        allowActiveProfileSwitch: Boolean,
        canPersist: () -> Boolean,
    ): ActiveProfilePersistResult = withFileLock(lockFile) {
        val payload = readPayload()
        val all = readAll(payload)
        if (all.none { it.id == id }) {
            return@withFileLock ActiveProfilePersistResult.PROFILE_MISSING
        }
        val diskActiveId = activeIdOf(payload)
        if (!canPersist() ||
            !shouldPersistActiveProfileId(
                id,
                diskActiveId,
                expectedActiveId,
                allowActiveProfileSwitch,
            )
        ) {
            return@withFileLock ActiveProfilePersistResult.SKIPPED
        }
        if (diskActiveId != id) {
            writeAll(all, id)
        }
        ActiveProfilePersistResult.PERSISTED
    }

    enum class ActiveProfilePersistResult {
        PERSISTED,
        SKIPPED,
        PROFILE_MISSING,
    }

    @Synchronized
    fun getActiveProfile(): BeamProfile? = withFileLock(lockFile) {
        val payload = readPayload()
        val activeId = activeIdOf(payload) ?: return@withFileLock null
        readAll(payload).find { it.id == activeId }
    }

    private fun readAll(payload: JSONObject? = readPayload()): List<BeamProfile> =
        parseProfiles(payload)

    private fun writeAll(profiles: List<BeamProfile>, activeId: String?) {
        val payload = serializeProfilesWithActiveId(profiles, activeId).toString()
        val tmp = File(dir, "profiles.enc.tmp")
        val encrypted = ProfileCrypto.encrypt(payload.toByteArray(Charsets.UTF_8))
        FileOutputStream(tmp).use { out ->
            out.write(encrypted)
            out.flush()
            out.fd.sync()
        }
        if (!tmp.renameTo(dataFile)) {
            tmp.delete()
            throw IllegalStateException("atomic profile write failed")
        }
    }

    private fun readPayload(): JSONObject? {
        if (!dataFile.exists()) return null
        val bytes: ByteArray = dataFile.readBytes()
        if (bytes.isEmpty()) return null
        return try {
            JSONObject(String(ProfileCrypto.decrypt(bytes), Charsets.UTF_8))
        } catch (e: Exception) {
            // Only quarantine on permanent ciphertext/key/JSON corruption.
            // Transient Keystore/TEE hiccups must rethrow without wiping profiles.enc.
            if (isPermanentCorruption(e)) {
                quarantineCorruptStore()
                null
            } else {
                throw e
            }
        }
    }

    /**
     * Parks an unreadable blob (corrupt file or a regenerated Keystore key) so
     * the next save writes a fresh one instead of failing forever.
     */
    private fun quarantineCorruptStore() {
        val prefix = "${dataFile.name}.corrupt-"
        val target = File(dir, "$prefix${System.currentTimeMillis()}")
        val moved = runCatching { dataFile.renameTo(target) }.getOrDefault(false)
        if (!moved) runCatching { dataFile.delete() }
        // Keep only the newest snapshots; an unreadable file must not fill the disk.
        val snapshots = dir.listFiles { f -> f.name.startsWith(prefix) } ?: return
        if (snapshots.size > MAX_QUARANTINE_FILES) {
            snapshots.sortedByDescending { it.name }
                .drop(MAX_QUARANTINE_FILES)
                .forEach { it.delete() }
        }
    }

    internal companion object {
        private const val MAX_QUARANTINE_FILES = 3

        fun isPermanentCorruption(e: Throwable): Boolean =
            e is BadPaddingException ||
                e is KeyPermanentlyInvalidatedException ||
                e is IllegalArgumentException ||
                e is JSONException

        fun activeIdOf(payload: JSONObject?): String? {
            val raw = payload?.optString("active_id")?.ifBlank { null } ?: return null
            return raw.takeIf { id -> parseProfiles(payload).any { it.id == id } }
        }

        fun parseProfilesWithActiveId(payload: JSONObject?): Pair<List<BeamProfile>, String?> {
            val profiles = parseProfiles(payload)
            val raw = payload?.optString("active_id")?.ifBlank { null }
            return profiles to raw?.takeIf { id -> profiles.any { it.id == id } }
        }

        fun resolveActiveIdAfterSave(
            currentActiveId: String?,
            savedProfileId: String,
            existingIds: Set<String>,
        ): String = currentActiveId?.takeIf { it.isNotBlank() && it in existingIds }
            ?: savedProfileId

        /**
         * True when [id] may become the stored active profile. An explicit
         * connect may switch only if the selection is still [expectedActiveId];
         * retries/background connects may only fill an empty selection or keep
         * [id] itself.
         */
        fun shouldPersistActiveProfileId(
            id: String,
            diskActiveId: String?,
            expectedActiveId: String?,
            allowActiveProfileSwitch: Boolean,
        ): Boolean = when {
            diskActiveId == id -> true
            allowActiveProfileSwitch -> diskActiveId == expectedActiveId
            else -> diskActiveId == null
        }

        fun renameProfileInList(
            profiles: List<BeamProfile>,
            id: String,
            newName: String,
        ): List<BeamProfile>? {
            val index = profiles.indexOfFirst { it.id == id }
            if (index < 0) return null
            return profiles.mapIndexed { i, p -> if (i == index) p.copy(name = newName) else p }
        }

        fun serializeProfilesWithActiveId(
            profiles: List<BeamProfile>,
            activeId: String?,
        ): JSONObject {
            val arr = JSONArray()
            for (p in profiles) {
                arr.put(
                    JSONObject()
                        .put("id", p.id)
                        .put("name", p.name)
                        .put("uri", p.uri)
                        .put("kind", p.kind.wire)
                        .put("server_host", p.serverHost)
                        .put("server_port", p.serverPort)
                        .put("created_at_ms", p.createdAtMs),
                )
            }
            return JSONObject()
                .put("profiles", arr)
                .put("active_id", activeId)
        }

        fun parseProfiles(payload: JSONObject?): List<BeamProfile> {
            if (payload == null) return emptyList()
            val out = mutableListOf<BeamProfile>()
            val arr = payload.optJSONArray("profiles") ?: JSONArray()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id")
                val uri = o.optString("uri")
                if (id.isBlank() || uri.isBlank()) continue
                val kind = ProfileKind.fromStored(o.optString("kind"), uri) ?: continue
                out += BeamProfile(
                    id = id,
                    name = o.optString("name"),
                    uri = uri,
                    serverHost = o.optString("server_host"),
                    serverPort = o.optInt("server_port", 443),
                    createdAtMs = o.optLong("created_at_ms"),
                    kind = kind,
                )
            }
            return out
        }
    }
}
