// Copyright 2026, AsteriskNG contributors
// SPDX-License-Identifier: GPL-3.0

package features.proxy.server

import features.proxy.server.model.InsecureTlsException
import features.proxy.server.model.ProxyServer
import features.proxy.server.model.ProxyUrlInsecureKeys
import features.proxy.server.model.getUrlOrNull
import features.proxy.server.usecase.ProxyServerImportSource
import features.proxy.server.usecase.importProxyServersFromText
import io.ktor.http.Url
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import utils.encodeBase64

class PinnedTlsImportTest {
    private val pin = "ab".repeat(32)
    private val id = "00000000-0000-0000-0000-000000000000"
    private val hy2 = "hysteria2://password@example.com:443?sni=example.com&insecure=1"
    private val vless = "vless://$id@example.com:443?security=tls&allowInsecure=1&type=ws&path=/ws"

    @Test
    fun pinnedLinksKeepThePinInXrayAndOnReimport() {
        assertPinned("$hy2&pinSHA256=$pin#test", "pinSHA256")
        assertPinned("$vless&pcs=$pin#test", "pcs")
        assertPinned("trojan://password@example.com:443?skip-cert-verify=true&pcs=$pin", "pcs")
        assertPinned("vmess://$id@example.com:443?tls=1&allow_insecure=true&pcs=$pin", "pcs")
    }

    @Test
    fun aliasesAndMultiplePinsUseTheProtocolExportFormat() {
        val pins = pin + "," + List(32) { "CD" }.joinToString(":")
        assertPinned("$hy2&pcs=$pins", "pinSHA256", pins)
        assertPinned("$vless&pinSHA256=$pins", "pcs", pins)
    }

    @Test
    fun missingMalformedOrConflictingPinsAreRejected() {
        for (bad in listOf("", "x".repeat(64), pin.dropLast(1), "$pin,invalid", "$pin,")) {
            assertThrows(InsecureTlsException::class.java) { ProxyServer.parse("$hy2&pinSHA256=$bad") }
            assertThrows(InsecureTlsException::class.java) { ProxyServer.parse("$vless&pcs=$bad") }
        }
        assertThrows(InsecureTlsException::class.java) { ProxyServer.parse("$vless&pcs=$pin&pcs=bad") }
        assertThrows(InsecureTlsException::class.java) { ProxyServer.parse("$hy2&pinSHA256=$pin&pcs=bad") }
    }

    @Test
    fun onlyEnabledFlagsRequirePinsAndPinsNeverEnableTls() {
        for (key in ProxyUrlInsecureKeys) {
            val link = vless.replace("allowInsecure=1", "$key=0")
            ProxyServer.parse(link)
            assertThrows(InsecureTlsException::class.java) { ProxyServer.parse("$link&$key=true") }
        }
        for (mode in listOf("none", "reality")) {
            assertThrows(InsecureTlsException::class.java) {
                ProxyServer.parse(vless.replace("security=tls", "security=$mode") + "&pcs=$pin")
            }
        }
    }

    @Test
    fun legacyVmessRequiresTlsAndKeepsThePin() {
        val json = """{"add":"example.com","port":443,"id":"$id","tls":"tls","insecure":true,"pcs":"$pin"}"""
        assertPinned("vmess://${json.encodeBase64()}", "pcs")
        assertThrows(InsecureTlsException::class.java) {
            ProxyServer.parse("vmess://${json.replace(pin, "").encodeBase64()}")
        }
    }

    @Test
    fun legacyVmessAcceptsMatchingPinAliasesAndRejectsConflicts() {
        fun link(insecure: Boolean, alias: JsonElement, pcs: String? = null): String {
            val json = buildJsonObject {
                put("add", "example.com")
                put("port", 443)
                put("id", id)
                put("tls", "tls")
                if (insecure) put("allowInsecure", true)
                if (pcs != null) put("pcs", pcs)
                put("pinSHA256", alias)
            }
            return "vmess://${json.toString().encodeBase64()}"
        }
        for (insecure in listOf(false, true)) {
            assertPinned(link(insecure, JsonPrimitive(pin)), "pcs")
            assertPinned(link(insecure, JsonPrimitive(pin), pin), "pcs")
            for (other in listOf(JsonPrimitive("cd".repeat(32)), JsonPrimitive("bad"), JsonArray(emptyList()))) {
                assertThrows(InsecureTlsException::class.java) {
                    ProxyServer.parse(link(insecure, other, pin))
                }
            }
        }
        assertThrows(InsecureTlsException::class.java) {
            ProxyServer.parse(link(true, JsonNull))
        }
    }

    @Test
    fun legacyVmessKeepsAlpnOrderAndTlsSettingsAcrossSharing() {
        for (alpn in listOf("""["h2", " http/1.1 "]""", "\"h2,http/1.1\"")) {
            val json = """{"add":"example.com","port":443,"id":"$id","net":"ws","tls":"tls",
                "sni":"edge.example.com","fp":"chrome","alpn":$alpn,"pcs":"$pin"}"""
            val server = ProxyServer.parse("vmess://${json.encodeBase64()}")
            val shared = ProxyServer.parse(requireNotNull(server.getUrlOrNull()))
            for (node in listOf(server, shared)) {
                val stream = requireNotNull(node.toXrayOutbound("test").streamSettings)
                val tls = stream.getValue("tlsSettings").jsonObject
                assertEquals(listOf("h2", "http/1.1"), tls.getValue("alpn").jsonArray.map { it.jsonPrimitive.content })
                assertEquals("edge.example.com", tls.getValue("serverName").jsonPrimitive.content)
                assertEquals("chrome", tls.getValue("fingerprint").jsonPrimitive.content)
                assertEquals(pin, tls.getValue("pinnedPeerCertSha256").jsonPrimitive.content)
            }
        }
    }

    @Test
    fun legacyVmessHandlesEmptyAlpnAndRejectsMalformedLists() {
        fun parse(alpn: String): ProxyServer<*> {
            val json = """{"add":"example.com","port":443,"id":"$id","tls":"tls","alpn":$alpn}"""
            return ProxyServer.parse("vmess://${json.encodeBase64()}")
        }
        for (empty in listOf("[]", "null")) {
            val stream = requireNotNull(parse(empty).toXrayOutbound("test").streamSettings)
            assertFalse("alpn" in stream.getValue("tlsSettings").jsonObject)
        }
        for (invalid in listOf("[1]", "[null]", "[{}]", """[" "]""", """["h2,http/1.1"]""")) {
            assertThrows(IllegalArgumentException::class.java) { parse(invalid) }
        }
    }

    @Test
    fun clipboardDoesNotRetryMalformedPinListsAsEmbeddedUrls() = runBlocking {
        val link = "$hy2&pinSHA256=$pin,"
        val result = importProxyServersFromText("$link\n$link", ProxyServerImportSource.Clipboard)
        assertTrue(result.servers.isEmpty())
        assertEquals(1, result.skippedInsecureCount)
    }

    @Test
    fun subscriptionsCountRejectedLinksOnceAndKeepUsableServers() = runBlocking {
        val source = ProxyServerImportSource.SubscriptionUrl
        val mixed = importProxyServersFromText("$hy2&pinSHA256=$pin#ok\n$vless\n$vless".encodeBase64(), source)
        assertEquals(2, mixed.urlCount)
        assertEquals(1, mixed.servers.size)
        assertEquals(1, mixed.skippedInsecureCount)

        val rejected = importProxyServersFromText("$hy2\n$vless&pcs=invalid".encodeBase64(), source)
        assertTrue(rejected.servers.isEmpty())
        assertEquals(2, rejected.skippedInsecureCount)
    }

    private fun assertPinned(link: String, key: String, expected: String = pin) {
        val server = ProxyServer.parse(link)
        val exported = requireNotNull(server.getUrlOrNull())
        val parameters = Url(exported).parameters
        assertEquals(expected, parameters[key])
        assertTrue(ProxyUrlInsecureKeys.none { parameters[it] != null })
        for (node in listOf(server, ProxyServer.parse(exported))) {
            val stream = requireNotNull(node.toXrayOutbound("test").streamSettings)
            assertEquals("tls", stream.getValue("security").jsonPrimitive.content)
            val tls = stream.getValue("tlsSettings").jsonObject
            assertEquals(expected, tls.getValue("pinnedPeerCertSha256").jsonPrimitive.content)
            assertFalse("allowInsecure" in tls)
        }
    }
}
