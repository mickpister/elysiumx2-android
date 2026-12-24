package org.elysiumx2.browser.dnis

import java.util.Base64

/**
 * DNIS Wizard Complete Script generator (Android / Termux), synchronized with the
 * elysiumx2-dnis-container onboarding generator (src/onboarding/wizard-script.ts).
 *
 * The browser only PREPARES the DNIS identity, SSH keys and container parameters. It never
 * installs, builds or starts the local container. The single self-contained script produced
 * here is what the user pastes into Termux to install dependencies, place the keys, clone and
 * build the container repository, write the prepared parameters, start the localhost
 * 127.0.0.1:<port> SSH listener and connect.
 */
object DnisWizard {
    const val PLATFORM = "termux"
    const val SHELL_NAME = "Termux"
    const val REPO_URL = "https://github.com/mickpister/elysiumx2-dnis-container.git"
    private const val HEREDOC_MARK = "ELYSIUM_DNIS_EOF"

    const val PREPARATION_NOTICE =
        "The browser only prepares the DNIS identity, SSH keys and container parameters. Nothing is installed, built or running on this device until you run the Wizard Complete Script in Termux."

    const val UPFRONT_BANNER =
        "Nothing is installed, built or listening on 127.0.0.1:2222 (or any 2222+ port) until you paste and run the Wizard Complete Script at the bottom of this page in Termux. The steps below only prepare your DNIS identity, SSH keys and container parameters."

    const val CLIPBOARD_WARNING =
        "Security Warning: This script auto-installs your private and public SSH key pair. Before copying and pasting, please go offline (or use the Export button instead of the clipboard), and immediately clear your clipboard cache after pasting into Termux. Also clear your keyboard / OS clipboard history, which may keep a copy of the script."

    val MODULES = listOf(
        "DNIS daemon toggled & Genesis Anchor verified",
        "BHC network-wide token issued",
        "DNIS distributed ID & parameters prepared",
        "SSH keypair & config prepared (and private key exported if desired)",
        "Ready to run the Wizard Complete Script in Termux",
    )

    data class Params(
        val label: String,
        val distributedId: String,
        val containerName: String,
        val port: Int,
        val flavor: String,
        val tierMb: Int,
        val privateKeyPem: String,
        val publicKeyPem: String,
        val sshConfigSnippet: String,
        val bhcTokenId: String,
        val genesisMerkleRoot: String,
    )

    data class Placement(val item: String, val title: String, val path: String, val permissions: String, val purpose: String)

    data class ExportFile(val filename: String, val mimeType: String, val content: String)

    fun paramsFor(o: GuidedOnboardingResult, flavor: String, tierMb: Int): Params {
        val c = o.step5BusyBoxSshCredentials
        val label = o.distributedId.substringBefore(".")
        return Params(
            label = label,
            distributedId = o.distributedId,
            containerName = c.nameCard.containerHandle,
            port = c.binding.port,
            flavor = flavor,
            tierMb = tierMb,
            privateKeyPem = c.clientPrivateKeyPem,
            publicKeyPem = c.clientPublicKeyPem,
            sshConfigSnippet = c.sshConfigSnippet,
            bhcTokenId = o.step2NetworkToken.certificate.bhcId,
            genesisMerkleRoot = o.merkleGenesisRootHex,
        )
    }

    fun sanitizeLabel(label: String): String {
        val clean = label.trim().lowercase().replace(Regex("[^a-z0-9-]"), "-").replace(Regex("^-+|-+$"), "").take(32)
        if (clean.isEmpty()) throw IllegalArgumentException("DNIS label must contain at least one letter or digit")
        return clean
    }

    fun canonicalFlavor(flavor: String?): String = when ((flavor ?: "alpine").trim().lowercase()) {
        "void", "void-musl" -> "void-musl"
        "debian", "debian-slim" -> "debian-slim"
        "ubuntu", "ubuntu-minimal" -> "ubuntu-minimal"
        "devuan", "devuan-slim" -> "devuan-slim"
        else -> "alpine"
    }

    private fun safeToken(value: String?, fallback: String, pattern: Regex): String {
        val v = (value ?: "").trim()
        return if (v.isNotEmpty() && pattern.matches(v)) v else fallback
    }

    /** OpenSSH "ssh-ed25519 AAAA... comment" authorized_keys line from the SPKI PEM public key. */
    fun toOpenSshPublicKey(publicKeyPem: String, comment: String): String {
        val trimmed = publicKeyPem.trim()
        if (trimmed.startsWith("ssh-ed25519")) {
            val parts = trimmed.split(Regex("\\s+"))
            return "ssh-ed25519 " + (parts.getOrNull(1) ?: "") + " " + comment
        }
        val der = DnisCrypto.pemDer(trimmed)
        require(der.size >= 32) { "Invalid Ed25519 public key" }
        val raw = der.copyOfRange(der.size - 32, der.size)
        fun field(b: ByteArray): ByteArray {
            val len = byteArrayOf((b.size ushr 24).toByte(), (b.size ushr 16).toByte(), (b.size ushr 8).toByte(), b.size.toByte())
            return len + b
        }
        val blob = field("ssh-ed25519".toByteArray(Charsets.US_ASCII)) + field(raw)
        return "ssh-ed25519 " + Base64.getEncoder().encodeToString(blob) + " " + comment
    }

    private fun normalizePem(pem: String): String {
        val body = pem.replace("\r\n", "\n").trim()
        require(Regex("-----BEGIN [A-Z ]*PRIVATE KEY-----").containsMatchIn(body) && Regex("-----END [A-Z ]*PRIVATE KEY-----").containsMatchIn(body)) { "Private key must be a PEM private key" }
        require(!body.contains(HEREDOC_MARK)) { "Private key contains a reserved marker" }
        return body + "\n"
    }

    private class N(
        val label: String, val distributedId: String, val containerName: String, val port: Int, val flavor: String,
        val tierMb: Int, val privateKeyPem: String, val publicKey: String, val sshConfigSnippet: String,
        val bhcTokenId: String, val genesisMerkleRoot: String,
    )

    private fun normalize(p: Params): N {
        val label = sanitizeLabel(p.label)
        val port = if (p.port in 1..65535) p.port else 2222
        val distributedId = safeToken(p.distributedId, label, Regex("^[A-Za-z0-9._-]{1,128}$"))
        var snippet = p.sshConfigSnippet.replace("\r\n", "\n").trim()
        if (snippet.isEmpty() || snippet.contains(HEREDOC_MARK) || !Regex("^Host\\s+", RegexOption.MULTILINE).containsMatchIn(snippet)) {
            snippet = listOf(
                "# ElysiumX2 DNIS Localhost-Only SSH Binding for " + distributedId,
                "Host elysium-" + label, "  HostName 127.0.0.1", "  Port " + port, "  User elysium",
                "  IdentityFile ~/.ssh/elysium_" + label + "_ed25519", "  IdentitiesOnly yes",
                "  PasswordAuthentication no", "  KbdInteractiveAuthentication no", "  StrictHostKeyChecking accept-new",
                "  ServerAliveInterval 20", "  ServerAliveCountMax 3",
            ).joinToString("\n")
        }
        return N(
            label, distributedId,
            safeToken(p.containerName, "elysium-" + label, Regex("^[A-Za-z0-9._-]{1,128}$")),
            port, canonicalFlavor(p.flavor), p.tierMb,
            normalizePem(p.privateKeyPem), toOpenSshPublicKey(p.publicKeyPem, "elysiumx2-dnis-" + label),
            snippet + "\n",
            safeToken(p.bhcTokenId, "", Regex("^[A-Za-z0-9:._-]{0,200}$")),
            safeToken(p.genesisMerkleRoot, "", Regex("^[A-Fa-f0-9]{0,256}$")),
        )
    }

    private fun q(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

    private fun containerParamsJson(n: N): String = listOf(
        "{",
        "  \"schema\": \"elysiumx2-dnis-container-params/1\",",
        "  \"preparedBy\": \"ElysiumX2 browser (parameters only; the browser does not install, build or start the container)\",",
        "  \"label\": " + q(n.label) + ",",
        "  \"distributedId\": " + q(n.distributedId) + ",",
        "  \"containerName\": " + q(n.containerName) + ",",
        "  \"port\": " + n.port + ",",
        "  \"bindHost\": \"127.0.0.1\",",
        "  \"flavor\": " + q(n.flavor) + ",",
        "  \"tierMb\": " + n.tierMb + ",",
        "  \"bhcTokenId\": " + q(n.bhcTokenId) + ",",
        "  \"genesisMerkleRoot\": " + q(n.genesisMerkleRoot) + ",",
        "  \"repository\": " + q(REPO_URL) + ",",
        "  \"authorizedKeys\": " + q("~/.elysiumx2-dnis/" + n.label + "/authorized_keys") + ",",
        "  \"flavorInstallCommand\": " + q("./scripts/elysium-install.sh " + n.flavor + " nginx none"),
        "}",
        "",
    ).joinToString("\n")

    private fun shQuote(s: String) = "'" + s.replace("'", "'\\''") + "'"

    private fun heredoc(name: String, body: String): List<String> =
        listOf("cat > \"\$TMPDIR_W/" + name + "\" <<'" + HEREDOC_MARK + "'") + body.replace(Regex("\n$"), "").split("\n") + listOf(HEREDOC_MARK)

    fun scriptFilename(label: String) = "elysium-termux-setup-" + sanitizeLabel(label) + ".sh"
    fun privateKeyFilename(label: String) = "elysium_" + sanitizeLabel(label) + "_ed25519"
    fun publicKeyFilename(label: String) = "elysium_" + sanitizeLabel(label) + "_ed25519.pub"

    fun buildScript(p: Params): String {
        val n = normalize(p)
        val lines = ArrayList<String>()
        lines += listOf(
            "#!/usr/bin/env sh",
            "# ============================================================================",
            "# ElysiumX2 DNIS - Wizard Complete Script (Android - Termux)",
            "# Distributed ID: " + n.distributedId,
            "# The ElysiumX2 browser only PREPARED the DNIS identity, SSH keys and container",
            "# parameters. This script is what actually installs dependencies, places the keys,",
            "# clones and builds the DNIS container repository, writes the parameters, starts",
            "# the localhost 127.0.0.1:" + n.port + " SSH listener and connects.",
            "# Re-running it is safe: existing keys/config are kept and the repository is updated.",
            "# Security: this script contains your private key. Run it offline if possible and",
            "# clear your clipboard (and keyboard/OS clipboard history) right after pasting.",
            "# ============================================================================",
            "set -eu",
            "",
            "LABEL=" + shQuote(n.label),
            "PORT=" + n.port,
            "REPO_URL=" + shQuote(REPO_URL),
            "REPO_DIR=\"\$HOME/elysiumx2-dnis-container\"",
            "DNIS_DIR=\"\$HOME/.elysiumx2-dnis/\$LABEL\"",
            "SSH_DIR=\"\$HOME/.ssh\"",
            "KEY=\"\$SSH_DIR/elysium_\${LABEL}_ed25519\"",
            "PUB=\"\$KEY.pub\"",
            "CONF=\"\$SSH_DIR/config.d/elysium-\$LABEL.conf\"",
            "TMPDIR_W=\"\$(mktemp -d 2>/dev/null || { mkdir -p \"\$HOME/.elysiumx2-dnis/.wizard-tmp\" && echo \"\$HOME/.elysiumx2-dnis/.wizard-tmp\"; })\"",
            "trap 'rm -rf \"\$TMPDIR_W\"' EXIT",
            "step() { printf '\\n==> %s\\n' \"\$1\"; }",
            "",
            "step \"1/9 Installing Termux dependencies (openssh git nodejs-lts proot busybox curl tar)\"",
            "pkg update -y || true",
            "pkg install -y openssh git nodejs-lts proot busybox curl tar",
            "",
            "step \"2/9 Creating ~/.ssh and ~/.ssh/config.d (chmod 700)\"",
            "mkdir -p \"\$SSH_DIR/config.d\" \"\$DNIS_DIR\"",
            "chmod 700 \"\$SSH_DIR\" \"\$SSH_DIR/config.d\" \"\$DNIS_DIR\" 2>/dev/null || true",
            "",
            "step \"3/9 Writing the private key to \$KEY (chmod 600)\"",
        )
        lines += heredoc("priv", n.privateKeyPem)
        lines += listOf(
            "mv \"\$TMPDIR_W/priv\" \"\$KEY\"",
            "chmod 600 \"\$KEY\"",
            "# Best-effort: clear the Termux clipboard now that the key is on disk.",
            "command -v termux-clipboard-set >/dev/null 2>&1 && printf '' | termux-clipboard-set || true",
            "echo \"Reminder: clear your clipboard cache and your keyboard / OS clipboard history now.\"",
            "",
            "step \"4/9 Writing the public key to \$PUB (chmod 644) and the container authorized_keys (chmod 600)\"",
        )
        lines += heredoc("pub", n.publicKey + "\n")
        lines += listOf(
            "mv \"\$TMPDIR_W/pub\" \"\$PUB\"",
            "chmod 644 \"\$PUB\"",
            "touch \"\$DNIS_DIR/authorized_keys\"",
            "PUB_BODY=\"\$(awk '{print \$2}' \"\$PUB\")\"",
            "if ! awk -v k=\"\$PUB_BODY\" '\$2 == k { found = 1 } END { exit found ? 0 : 1 }' \"\$DNIS_DIR/authorized_keys\"; then",
            "  cat \"\$PUB\" >> \"\$DNIS_DIR/authorized_keys\"",
            "fi",
            "chmod 600 \"\$DNIS_DIR/authorized_keys\"",
            "",
            "step \"5/9 Writing \$CONF (chmod 600) and ensuring ~/.ssh/config includes config.d/*.conf\"",
        )
        lines += heredoc("conf", n.sshConfigSnippet)
        lines += listOf(
            "mv \"\$TMPDIR_W/conf\" \"\$CONF\"",
            "# The localhost sshd logs in as YOUR local user (there is no separate \"elysium\" account on this device).",
            "LOCAL_USER=\"\$(id -un 2>/dev/null || whoami)\"",
            "awk -v u=\"\$LOCAL_USER\" '{ if (\$1 == \"User\") { print \"  User \" u } else { print } }' \"\$CONF\" > \"\$CONF.tmp\" && mv \"\$CONF.tmp\" \"\$CONF\"",
            "chmod 600 \"\$CONF\"",
            "touch \"\$SSH_DIR/config\"",
            "if ! grep -Eq '^[[:space:]]*Include[[:space:]]+config\\.d/\\*\\.conf' \"\$SSH_DIR/config\"; then",
            "  { printf '%s\\n' 'Include config.d/*.conf'; cat \"\$SSH_DIR/config\"; } > \"\$SSH_DIR/config.tmp\" && mv \"\$SSH_DIR/config.tmp\" \"\$SSH_DIR/config\"",
            "fi",
            "chmod 600 \"\$SSH_DIR/config\"",
            "",
            "step \"6/9 Cloning or updating the DNIS container repository in \$REPO_DIR and building it\"",
            "if [ -d \"\$REPO_DIR/.git\" ]; then",
            "  git -C \"\$REPO_DIR\" pull --ff-only || echo \"Could not update the repository (continuing with the existing copy).\"",
            "else",
            "  git clone \"\$REPO_URL\" \"\$REPO_DIR\"",
            "fi",
            "cd \"\$REPO_DIR\"",
            "npm install",
            "npm run build",
            "",
            "step \"7/9 Writing the browser-prepared container parameters to \$DNIS_DIR/container-params.json\"",
        )
        lines += heredoc("params", containerParamsJson(n))
        lines += listOf(
            "mv \"\$TMPDIR_W/params\" \"\$DNIS_DIR/container-params.json\"",
            "chmod 600 \"\$DNIS_DIR/container-params.json\"",
            "",
            "step \"8/9 Starting the localhost 127.0.0.1:\$PORT SSH listener\"",
            "if [ -f ./scripts/elysium-local-sshd.sh ]; then",
            "  chmod +x ./scripts/elysium-local-sshd.sh 2>/dev/null || true",
            "  sh ./scripts/elysium-local-sshd.sh --port \"\$PORT\" --label \"\$LABEL\" --authorized-keys \"\$DNIS_DIR/authorized_keys\" --state-dir \"\$DNIS_DIR/sshd\"",
            "else",
            "  echo \"scripts/elysium-local-sshd.sh not found in this repository copy; using the built-in localhost sshd fallback.\"",
            "  mkdir -p \"\$DNIS_DIR/sshd\"",
            "  chmod 700 \"\$DNIS_DIR/sshd\" 2>/dev/null || true",
            "  [ -f \"\$DNIS_DIR/sshd/ssh_host_ed25519_key\" ] || ssh-keygen -q -t ed25519 -N \"\" -f \"\$DNIS_DIR/sshd/ssh_host_ed25519_key\"",
            "  cat > \"\$DNIS_DIR/sshd/sshd_config\" <<'ELYSIUM_SSHD_EOF'",
            "# placeholder",
            "ELYSIUM_SSHD_EOF",
            "fi",
            "",
        )
        // The fallback sshd_config must reference runtime paths, so write it with an unquoted heredoc.
        val fbStart = lines.indexOf("# placeholder")
        lines[fbStart - 1] = "  cat > \"\$DNIS_DIR/sshd/sshd_config\" <<ELYSIUM_SSHD_EOF"
        lines.removeAt(fbStart)
        val idx = lines.indexOf("ELYSIUM_SSHD_EOF")
        lines.addAll(idx, listOf(
            "ListenAddress 127.0.0.1",
            "Port \$PORT",
            "HostKey \$DNIS_DIR/sshd/ssh_host_ed25519_key",
            "PidFile \$DNIS_DIR/sshd/sshd.pid",
            "AuthorizedKeysFile \$DNIS_DIR/authorized_keys",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "PermitRootLogin no",
            "UsePAM no",
            "StrictModes no",
        ))
        val endIdx = lines.indexOf("ELYSIUM_SSHD_EOF")
        lines[endIdx] = "ELYSIUM_SSHD_EOF"
        lines.addAll(endIdx + 1, listOf(
            "chmod 600 \"\$DNIS_DIR/sshd/sshd_config\"",
            "if ! (command -v node >/dev/null 2>&1 && node -e 'const s=require(\"net\").connect({host:\"127.0.0.1\",port:Number(process.argv[1])});s.setTimeout(1500);s.on(\"connect\",()=>{s.destroy();process.exit(0)});s.on(\"timeout\",()=>{s.destroy();process.exit(1)});s.on(\"error\",()=>process.exit(1));' \"\$PORT\" >/dev/null 2>&1); then",
            "    SSHD_BIN=\"\"; for c in \"\${PREFIX:-}/bin/sshd\" /usr/sbin/sshd /usr/local/sbin/sshd \"\$(command -v sshd 2>/dev/null || true)\"; do if [ -n \"\$c\" ] && [ -x \"\$c\" ]; then SSHD_BIN=\"\$c\"; break; fi; done",
            "    [ -n \"\$SSHD_BIN\" ] || { echo \"sshd not found. Install OpenSSH first.\"; exit 1; }",
            "    \"\$SSHD_BIN\" -f \"\$DNIS_DIR/sshd/sshd_config\"",
            "  sleep 1",
            "fi",
        ))
        lines += listOf(
            "step \"9/9 Ready\"",
            "echo \"Inside the SSH shell, install your Linux flavor with:\"",
            "echo \"    cd ~/elysiumx2-dnis-container && ./scripts/elysium-install.sh " + n.flavor + " nginx none\"",
            "echo \"Reconnect later with:\"",
            "echo \"    ssh -F ~/.ssh/config.d/elysium-\$LABEL.conf elysium-\$LABEL\"",
            "if [ \"\${ELYSIUM_DNIS_NO_CONNECT:-0}\" = \"1\" ]; then",
            "echo \"Auto-connect skipped (ELYSIUM_DNIS_NO_CONNECT=1).\"",
            "elif [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then",
            "echo \"Connecting to elysium-\$LABEL ...\"",
            "ssh -F \"\$CONF\" \"elysium-\$LABEL\" < /dev/tty",
            "else",
            "ssh -F \"\$CONF\" \"elysium-\$LABEL\"",
            "fi",
            "",
        )
        return lines.joinToString("\n")
    }

    fun publicKeyFile(p: Params): String = normalize(p).publicKey + "\n"

    fun keyPlacementGuide(label: String): List<Placement> {
        val l = sanitizeLabel(label)
        return listOf(
            Placement("private-key", "Private key (keep secret, never share)", "~/.ssh/elysium_" + l + "_ed25519", "chmod 600 (owner read/write only)",
                "Your SSH login key. Use Export Private Key to save it, or let the Wizard Complete Script write it here for you."),
            Placement("public-key", "Public key", "~/.ssh/elysium_" + l + "_ed25519.pub", "chmod 644", "The matching public half of the key pair."),
            Placement("authorized-keys", "Container authorized_keys (server side)", "~/.elysiumx2-dnis/" + l + "/authorized_keys", "chmod 600",
                "The same public key, appended here so the localhost SSH listener accepts your private key."),
            Placement("ssh-config", "SSH client config for this container", "~/.ssh/config.d/elysium-" + l + ".conf", "chmod 600 (.ssh and config.d folders: chmod 700)",
                "Defines the host alias elysium-" + l + ", which points to 127.0.0.1, and the private key to use."),
            Placement("ssh-config-include", "Main SSH config include line", "~/.ssh/config", "chmod 600",
                "Must start with: Include config.d/*.conf (so the per-container config is loaded)."),
            Placement("container-params", "Container parameters prepared by the browser", "~/.elysiumx2-dnis/" + l + "/container-params.json", "chmod 600",
                "Distributed ID, container name, port, flavor, BHC token ID and Genesis Merkle root."),
            Placement("container-repo", "DNIS container repository (cloned by the script)", "~/elysiumx2-dnis-container", "your user",
                "The local container code. It is only downloaded and built when the Wizard Complete Script runs in Termux."),
        )
    }

    /** Export payload for action=export&what=private|public|script, or null when nothing is prepared / unknown kind. */
    fun exportFile(kind: String?, o: GuidedOnboardingResult?, flavor: String, tierMb: Int): ExportFile? {
        if (o == null) return null
        val p = paramsFor(o, flavor, tierMb)
        return when (kind) {
            "private" -> ExportFile(privateKeyFilename(p.label), "application/octet-stream", normalizePem(p.privateKeyPem))
            "public" -> ExportFile(publicKeyFilename(p.label), "application/octet-stream", publicKeyFile(p))
            "script" -> ExportFile(scriptFilename(p.label), "application/x-sh", buildScript(p))
            else -> null
        }
    }
}
