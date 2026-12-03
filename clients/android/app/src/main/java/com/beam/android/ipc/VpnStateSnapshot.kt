package com.beam.android.ipc

import android.os.Parcel
import android.os.Parcelable

/**
 * Atomic cross-process state snapshot returned by `IBeamVpnService.getStateSnapshot()`.
 *
 * Bundling state, detail, and activeProfileId in one Parcelable eliminates torn
 * reads across separate Binder IPCs and halves round trips during bind/refresh.
 */
data class VpnStateSnapshot(
    val state: Int,
    val detail: String,
    val activeProfileId: String?,
) : Parcelable {

    override fun describeContents(): Int = 0

    override fun writeToParcel(dest: Parcel, flags: Int) {
        dest.writeInt(state)
        dest.writeString(detail)
        dest.writeString(activeProfileId)
    }

    companion object {
        @JvmField
        val CREATOR: Parcelable.Creator<VpnStateSnapshot> =
            object : Parcelable.Creator<VpnStateSnapshot> {
                override fun createFromParcel(source: Parcel): VpnStateSnapshot =
                    VpnStateSnapshot(
                        state = source.readInt(),
                        detail = source.readString().orEmpty(),
                        activeProfileId = source.readString(),
                    )

                override fun newArray(size: Int): Array<VpnStateSnapshot?> = arrayOfNulls(size)
            }
    }
}
