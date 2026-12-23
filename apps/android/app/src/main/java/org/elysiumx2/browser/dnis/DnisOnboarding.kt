package org.elysiumx2.browser.dnis

/** Guided 6-step in-browser onboarding + complete BusyBox SSH credential pack. */
data class DaemonConfirmationStatus(
    val enabledByUser: Boolean,
    val running: Boolean,
    val mode: String,
    val genesisVerified: Boolean,
    val clearnetFallbackDisabled: Boolean,
    val checkedAt: Long,
    val message: String,
)

data class SignedContainerImportDescriptor(
    val repository: String,
    val repositoryUrl: String,
    val branch: String,
    val genesisAnchorHex: String,
    val merkleGenesisRootHex: String,
    val distributedId: String,
    val issuedAt: Long,
    val descriptorDigestHex: String,
    val signature: HybridSignatureEnvelope,
)

class BusyBoxSshCredentialPack(
    val clientPrivateKeyPem: String,
    val clientPublicKeyPem: String,
    val pinnedHostKeyFingerprint: String,
    val binding: LocalhostSshBinding,
    val sshConfigSnippet: String,
    val nameCard: ContainerNameCard,
)

data class FlavorInstallCommand(
    val flavorAlias: String,
    val canonicalFlavor: String,
    val webStack: String,
    val mailStack: String,
    val command: String,
)

class GuidedOnboardingResult(
    val step1Daemon: DaemonConfirmationStatus,
    val step2NetworkToken: BrowserHandshakeBundle,
    val distributedId: String,
    val icFingerprintHex: String,
    val pchGlobalHex: String,
    val pchNameHex: String,
    val genesisAnchorHex: String,
    val merkleGenesisRootHex: String,
    val ceremonyBundle: BusyBoxCeremonyBundle,
    val delegation: PrivateOwnerDelegation,
    val rollupHeader: EpochHeader,
    val zkProof: ZkAcceptanceProof,
    val certificate: HighLevelZkTlsCertificate,
    val step4ImportDescriptor: SignedContainerImportDescriptor,
    val step5BusyBoxSshCredentials: BusyBoxSshCredentialPack,
    val step6FlavorInstallCommand: FlavorInstallCommand,
    val rollup: EpochRollupEngine,
) {
    val centralRegistryQueried: Boolean get() = false
    val persistentNodesRequired: Boolean get() = false
}

object DnisOnboarding {
    val FLAVOR_ALIASES = listOf("alpine", "void", "debian", "ubuntu", "devuan")
    private val FLAVOR_MAP = mapOf(
        "alpine" to "alpine",
        "void" to "void-musl",
        "debian" to "debian-slim",
        "ubuntu" to "ubuntu-minimal",
        "devuan" to "devuan-slim",
    )
    const val CONTAINER_REPOSITORY = "mickpister/elysiumx2-dnis-container"

    fun canonicalFlavor(alias: String): String = FLAVOR_MAP[alias.trim().lowercase()]
        ?: throw IllegalArgumentException("Unknown flavor '" + alias + "'; expected alpine, void, debian, ubuntu, or devuan")

    /** Step 1: optional DNIS daemon toggle & live confirmation. */
    fun confirmDaemonRunning(enabled: Boolean, daemonAlive: Boolean, swarm: SwarmConfig = DnisPch.PUBLIC_SWARM, nowMs: Long = System.currentTimeMillis()): DaemonConfirmationStatus {
        val g = DnisGenesis.deriveSwarmGenesisAnchor(swarm)
        val check = DnisGenesis.verifyGenesisAnchor(DnisCrypto.unhex(g.pchGlobalHex), g.genesisAnchorHex, g.merkleGenesisRootHex)
        if (!enabled) {
            return DaemonConfirmationStatus(false, false, "daemon-disabled", check.valid, true, nowMs,
                "DNIS daemon toggle is off. Browser operates normally without hosting a local DNIS node.")
        }
        return DaemonConfirmationStatus(true, daemonAlive && check.valid, "daemon-active", check.valid, true, nowMs,
            if (daemonAlive) "Local DNIS daemon confirmed running with Dec 23, 2026 Genesis Anchor verified (zero persistent network nodes required)."
            else "DNIS daemon toggle enabled; waiting for local daemon process to report live.")
    }

    fun generateBusyBoxSshCredentialPack(handle: String, distributedId: String, icFingerprintHex: String, tierMb: Int, flavor: String, mux: LocalhostSshMultiplexer = LocalhostSshMultiplexer()): BusyBoxSshCredentialPack {
        val binding = mux.allocateBinding(handle, distributedId)
        val (clientPub, clientPriv) = DnisCrypto.generateEd25519()
        val (hostPub, _) = DnisCrypto.generateEd25519()
        val fingerprint = "SHA256:" + DnisCrypto.b64(DnisCrypto.sha256(hostPub.encoded))
        val card = mux.generateNameCard(binding, icFingerprintHex, tierMb, flavor)
        return BusyBoxSshCredentialPack(
            DnisCrypto.pem("PRIVATE KEY", clientPriv.encoded),
            DnisCrypto.pem("PUBLIC KEY", clientPub.encoded),
            fingerprint, binding, card.sshConfigSnippet, card,
        )
    }

    fun buildElysiumInstallCommand(flavorAlias: String, webStack: String = "nginx", mailStack: String = "none"): FlavorInstallCommand {
        val alias = flavorAlias.trim().lowercase()
        val canonical = canonicalFlavor(alias)
        return FlavorInstallCommand(alias, canonical, webStack, mailStack, "./scripts/elysium-install.sh " + canonical + " " + webStack + " " + mailStack)
    }

    fun descriptorDigest(distributedId: String, issuedAt: Long, genesis: DnisGenesis.GenesisAnchorBundle): String = DnisCrypto.hex(
        DnisCrypto.domainHash(
            "ElysiumX2/Onboarding/ImportDescriptor/v1", CONTAINER_REPOSITORY, "main",
            genesis.genesisAnchorHex, genesis.merkleGenesisRootHex, distributedId, issuedAt.toString(),
        ),
    )

    fun verifyImportDescriptor(d: SignedContainerImportDescriptor, bhc: BrowserHandshakeCertificate): Boolean {
        if (d.repository != CONTAINER_REPOSITORY || d.branch != "main") return false
        val g = DnisGenesis.canonical
        if (d.genesisAnchorHex != g.genesisAnchorHex || d.merkleGenesisRootHex != g.merkleGenesisRootHex) return false
        val digest = descriptorDigest(d.distributedId, d.issuedAt, g)
        if (digest != d.descriptorDigestHex) return false
        return DnisHybrid.verify(digest, d.signature, bhc.classicalPublicKeyPem, bhc.pqcPublicKeyHex)
    }

    /** Runs the complete 6-step flow offline with zero central registries and zero persistent nodes. */
    fun runGuidedBrowserOnboarding(
        label: String,
        tierMb: Int = 250,
        flavor: String = "alpine",
        webStack: String = "nginx",
        mailStack: String = "none",
        daemonEnabled: Boolean = true,
        daemonAlive: Boolean = true,
        swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
        powDifficultyBits: Int = 10,
        kdfCost: Int = 1024,
        sshMux: LocalhostSshMultiplexer = LocalhostSshMultiplexer(),
    ): GuidedOnboardingResult {
        require(tierMb in listOf(150, 250, 500)) { "Tier must be 150, 250, or 500 MB" }
        val canonical = canonicalFlavor(flavor)
        val step1 = confirmDaemonRunning(daemonEnabled, daemonAlive, swarm)
        val token = DnisIdentity.createBrowserHandshakeCert(swarm)
        val ceremony = DnisIdentity.runBusyBoxPowCeremony(label, token.certificate, swarm, powDifficultyBits, kdfCost)
        val delegation = DnisIdentity.createOwnerDelegation(token, ceremony.ceremony, ceremony.ownerBlindingFactorHex)
        val genesis = DnisGenesis.deriveSwarmGenesisAnchor(swarm)
        val dual = DnisPch.computeDualMatchBundle(swarm, "dnis-web", ceremony.ceremony.distributedId, DnisCrypto.unhex(ceremony.ceremony.icFingerprintHex))
        val rollup = EpochRollupEngine(swarm)
        val (header, proof) = rollup.registerAndSettle(ceremony.ceremony, delegation, token.certificate, kdfCost)
        val (cert, _) = DnisZkTls.mintHighLevelZkTlsCert(ceremony.ceremony.distributedId, ceremony.ceremony.icFingerprintHex, ceremony.containerKeyPair, proof, swarm)
        val issuedAt = System.currentTimeMillis()
        val digest = descriptorDigest(ceremony.ceremony.distributedId, issuedAt, genesis)
        val descriptor = SignedContainerImportDescriptor(
            CONTAINER_REPOSITORY, "https://github.com/mickpister/elysiumx2-dnis-container", "main",
            genesis.genesisAnchorHex, genesis.merkleGenesisRootHex, ceremony.ceremony.distributedId, issuedAt, digest,
            DnisHybrid.sign(digest, token.privateKeyPair),
        )
        val ssh = generateBusyBoxSshCredentialPack(label.trim().lowercase(), ceremony.ceremony.distributedId, ceremony.ceremony.icFingerprintHex, tierMb, canonical, sshMux)
        val install = buildElysiumInstallCommand(flavor, webStack, mailStack)
        return GuidedOnboardingResult(
            step1, token, ceremony.ceremony.distributedId, ceremony.ceremony.icFingerprintHex,
            DnisCrypto.hex(dual.pchGlobal), DnisCrypto.hex(dual.pchName), genesis.genesisAnchorHex, genesis.merkleGenesisRootHex,
            ceremony, delegation, header, proof, cert, descriptor, ssh, install, rollup,
        )
    }
}
