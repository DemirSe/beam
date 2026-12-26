package com.beam.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkImportTest {
    @Test
    fun acceptsVlessAndBeam2Links() {
        val vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp#demo"
        val r1 = LinkImport.classify("  $vless  ")
        assertTrue(r1 is LinkImport.Result.Accepted)
        assertEquals(LinkImport.Kind.VLESS, (r1 as LinkImport.Result.Accepted).kind)
        assertEquals(vless, r1.uri)

        val beam2 = "beam2://AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8@203.0.113.10:8443?sni=whatsapp.net&name=phone"
        val r2 = LinkImport.classify(beam2)
        assertTrue(r2 is LinkImport.Result.Accepted)
        assertEquals(LinkImport.Kind.BEAM2, (r2 as LinkImport.Result.Accepted).kind)
        assertEquals(beam2, r2.uri)
    }

    @Test
    fun rejectsInvalidLinksWithoutEchoingSecrets() {
        val secret = "SUPERSECRETTOKEN123"
        val badScheme = LinkImport.classify("https://$secret@example.com")
        assertTrue(badScheme is LinkImport.Result.Rejected)
        assertFalse((badScheme as LinkImport.Result.Rejected).reason.contains(secret))

        assertTrue(LinkImport.classify(null) is LinkImport.Result.Rejected)
        assertTrue(LinkImport.classify("   ") is LinkImport.Result.Rejected)
        assertTrue(LinkImport.classify("beam2://a\nb") is LinkImport.Result.Rejected)
        assertTrue(LinkImport.classify("beam2://a b") is LinkImport.Result.Rejected)
        assertTrue(LinkImport.classify("beam2://${"a".repeat(LinkImport.MAX_LINK_LENGTH)}") is LinkImport.Result.Rejected)
    }
}
