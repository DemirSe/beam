package com.beam.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkImportTest {
    private val key = "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw"
    private val pin = "ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM"

    @Test
    fun acceptsVlessAndBeam2Links() {
        val vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp#demo"
        val r1 = LinkImport.classify("  $vless  ")
        assertTrue(r1 is LinkImport.Result.Accepted)
        assertEquals(LinkImport.Kind.VLESS, (r1 as LinkImport.Result.Accepted).kind)
        assertEquals(vless, r1.uri)

        val beam2 = "beam2://AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=$pin"
        val r2 = LinkImport.classify(beam2)
        assertTrue(r2 is LinkImport.Result.Accepted)
        assertEquals(LinkImport.Kind.BEAM2, (r2 as LinkImport.Result.Accepted).kind)
        assertEquals(beam2, r2.uri)
    }

    @Test
    fun beam2MetadataDefaultsNameSniAndParsesPin() {
        val withPin = "beam2://$key@beam.example.com:8443?sni=cdn.example.com&name=my%20server&pin=$pin"
        assertTrue(LinkImport.classify(withPin) is LinkImport.Result.Accepted)
        val info = LinkImport.parseBeam2(withPin)
        assertNotNull(info)
        assertEquals("my server", info!!.name)
        assertEquals("beam.example.com", info.host)
        assertEquals(8443, info.port)
        assertEquals("cdn.example.com", info.sni)
        assertEquals(pin, info.pin)

        val minimal = "beam2://$key@203.0.113.10:443?pin=$pin"
        val defaults = LinkImport.parseBeam2(minimal)
        assertNotNull(defaults)
        assertEquals("", defaults!!.name)
        assertEquals("203.0.113.10", defaults.host)
        assertEquals(443, defaults.port)
        assertEquals(LinkImport.DEFAULT_BEAM2_SNI, defaults.sni)
        assertEquals(pin, defaults.pin)
    }

    @Test
    fun rejectsMalformedBeam2LinksWithoutEchoingSecrets() {
        val badLinks = listOf(
            "beam2://",
            "beam2://$key",
            "beam2://$key@beam.example.com",
            "beam2://$key@beam.example.com:0?pin=$pin",
            "beam2://$key@beam.example.com:65536?pin=$pin",
            "beam2://$key@[2001:db8::1]:443?pin=$pin",
            "beam2://$key@beam.example.com:443?pin=$pin&sni=bad_host",
            "beam2://$key@203.0.113.1:443?pin=$pin&sni=203.0.113.1",
            "beam2://$key@0x7f.0.0.1:443?pin=$pin",
            "beam2://$key@beam.example.com:443?pin=$pin&sni=whatsapp.net&sni=whatsapp.net",
            "beam2://$key@beam.example.com:443?pin=$pin&unknown=1",
            "beam2://$key@beam.example.com:443?pin=$pin&",
            "beam2://$key@beam.example.com:443?pin=$pin&name=a+b",
            "beam2://$key@beam.example.com:443?pin=$pin&name=%0A",
            "beam2://$key@beam.example.com:443?pin=$pin&name=${"a".repeat(65)}",
            "beam2://$key@beam.example.com:443?pin=short",
            "beam2://$key@beam.example.com:443?pin=${pin.take(42)}=",
            "beam2://$key@beam.example.com:443",
            "beam2://$key@beam.example.com:443?sni=whatsapp.net&name=phone",
            "beam2://${"A".repeat(43)}@beam.example.com:443?pin=$pin",
            "$key@beam.example.com:443",
            "beam2://$key@beam.example.com:8443?pin=$pin${"a".repeat(1024)}",
        )
        for (bad in badLinks) {
            val result = LinkImport.classify(bad)
            assertTrue("must reject: $bad", result is LinkImport.Result.Rejected)
            assertFalse((result as LinkImport.Result.Rejected).reason.contains(key))
            assertNull(LinkImport.parseBeam2(bad))
        }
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
        assertTrue(LinkImport.classify("beam2://a\u00e9") is LinkImport.Result.Rejected)
        assertTrue(LinkImport.classify("beam2://${"a".repeat(LinkImport.MAX_LINK_LENGTH)}") is LinkImport.Result.Rejected)
    }
}
