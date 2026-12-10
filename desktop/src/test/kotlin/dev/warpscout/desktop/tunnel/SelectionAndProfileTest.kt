package dev.warpscout.desktop.tunnel

import dev.warpscout.core.config.WgConf
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.model.Candidate
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.EndpointStats
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.Verdict
import dev.warpscout.core.model.WarpAccount
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.EndpointPool
import dev.warpscout.core.net.EndpointSpec
import dev.warpscout.core.tune.PointMix
import dev.warpscout.core.tune.Scoring
import dev.warpscout.core.tune.Shortlist
import dev.warpscout.core.tune.TuningPriority
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SelectionAndProfileTest {

    private fun cand(
        host: String,
        port: Int,
        junk: JunkProfile,
        replies: Int = 3,
        ok: Int = -1,
        total: Int = 0
    ): Candidate {
        val cfg = WarpConfig(
            name = "test",
            account = WarpAccount("a=", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "172.16.0.2"),
            endpoint = Endpoint(host, port),
            junk = junk,
            allowedIps = "0.0.0.0/0",
            comments = listOf("профиль шума: ${junk.name}")
        )
        val stats = EndpointStats(cfg.endpoint, emptyList(), Verdict.HANDSHAKE_OK, replies, 3)
        return Candidate(
            config = cfg,
            stats = stats,
            parts = Scoring.evaluate(stats, replies > 0, ok.coerceAtLeast(0), total),
            resourcesOk = ok,
            resourcesTotal = total
        )
    }

    @Test
    fun `Shortlist excludes proven-broken 0-of-10 candidates in favor of untested alive candidates`() {
        val brokenNone1 = cand("162.159.192.10", 8886, JunkLibrary.none(), ok = 0, total = 10)
        val brokenNone2 = cand("162.159.195.6", 500, JunkLibrary.none(), ok = 0, total = 10)
        val workingUntestedSip = cand("162.159.192.10", 880, JunkLibrary.sip(), ok = -1, total = 0)
        val workingUntestedQuic = cand("162.159.193.4", 2408, JunkLibrary.quic("deepseek.com"), ok = -1, total = 0)

        val picked = Shortlist.pick(listOf(brokenNone1, brokenNone2, workingUntestedSip, workingUntestedQuic))
        assertEquals(2, picked.size)
        assertTrue(picked.none { it.resourcesTotal > 0 && it.resourcesOk == 0 }, "0/10 broken configs must not be shortlisted")
        assertTrue(picked.any { it.junk.name == "sip-invite" })
    }

    @Test
    fun `WgConf round-trip preserves real junk profile name instead of imported`() {
        val sipCfg = WarpConfig(
            name = "WARP-Auto",
            account = WarpAccount(
                privateB64 = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MTI=",
                peerPublicB64 = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                ipv4 = "172.16.0.2"
            ),
            endpoint = Endpoint("162.159.192.10", 880),
            junk = JunkLibrary.sip(),
            allowedIps = "0.0.0.0/0",
            comments = listOf("сгенерировано WARP Scout", "профиль шума: sip-invite")
        )
        val rendered = WgConf.render(sipCfg)
        val parsed = WgConf.toWarpConfig("Active", rendered)!!
        assertEquals("sip-invite", parsed.junk.name)

        val renderedAgain = WgConf.render(parsed)
        val parsedAgain = WgConf.toWarpConfig("Active2", renderedAgain)!!
        assertEquals("sip-invite", parsedAgain.junk.name)

        val noneCfg = sipCfg.copy(junk = JunkLibrary.none(), comments = emptyList())
        val parsedNone = WgConf.toWarpConfig("None", WgConf.render(noneCfg))!!
        assertEquals("none", parsedNone.junk.name)
    }

    @Test
    fun `PointMix forVerification and pickRefine span slash-24 subnets and prefix families`() {
        val ranked = listOf(
            EndpointStats(Endpoint("8.34.70.2", 859), emptyList(), Verdict.HANDSHAKE_OK, 3, 3),
            EndpointStats(Endpoint("8.35.211.6", 854), emptyList(), Verdict.HANDSHAKE_OK, 3, 3),
            EndpointStats(Endpoint("8.39.204.9", 864), emptyList(), Verdict.HANDSHAKE_OK, 3, 3),
            EndpointStats(Endpoint("8.47.69.7", 854), emptyList(), Verdict.HANDSHAKE_OK, 3, 3),
            EndpointStats(Endpoint("162.159.195.1", 2408), emptyList(), Verdict.HANDSHAKE_OK, 3, 3),
            EndpointStats(Endpoint("188.114.96.1", 2408), emptyList(), Verdict.HANDSHAKE_OK, 3, 3)
        )
        val refined = PointMix.pickRefine(emptyList(), ranked, limit = 5)
        val families = refined.take(3).map { PointMix.familyOf(it.endpoint.host) }.toSet()
        assertEquals(setOf("8", "162", "188"), families, "First 3 refine slots must cover 8.*, 162.*, and 188.*")

        val ordered = listOf(
            cand("8.34.70.2", 859, JunkLibrary.quic("akbars.ru")),
            cand("8.35.211.6", 854, JunkLibrary.sip()),
            cand("8.39.204.9", 864, JunkLibrary.tlsFixed()),
            cand("162.159.195.1", 2408, JunkLibrary.tlsFixed()),
            cand("188.114.96.1", 2408, JunkLibrary.sip())
        )
        val verify = PointMix.forVerification(ordered, max = 5)
        val verifyFamilies = verify.take(3).map { PointMix.familyOf(it.config.endpoint.host) }.toSet()
        assertEquals(setOf("8", "162", "188"), verifyFamilies, "First 3 verification slots must cover 8.*, 162.*, and 188.*")

        assertTrue(ExitInfo(colo = "DME", warpOn = true).isRussianColo)
        assertTrue(!ExitInfo(colo = "ARN", warpOn = true).isRussianColo)
    }

    @Test
    fun `EndpointPool stratified mode covers multiple Cloudflare subnets`() {
        val pool = EndpointPool.build(EndpointSpec(maxEndpoints = 120))
        assertEquals(120, pool.size)
        val subnets = pool.map { PointMix.subnetOf(it.host) }.toSet()
        assertTrue(subnets.size >= 8, "Stratified pool of 120 endpoints must cover >=8 subnets, got ${subnets.size}: $subnets")
    }

    @Test
    fun `Shortlist supports all TuningPriority strategies`() {
        val a = cand("162.159.192.10", 880, JunkLibrary.sip(), ok = 9, total = 10)
        val b = cand("188.114.96.4", 2408, JunkLibrary.tlsFixed(), ok = 6, total = 10)
        for (p in TuningPriority.entries) {
            val picked = Shortlist.pick(listOf(a, b), priority = p)
            assertEquals(2, picked.size)
        }
    }
}
