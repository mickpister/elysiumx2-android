package org.elysiumx2.browser.dnis

/**
 * Isolated BusyBox IRC container wizard (Android - Termux), mirroring
 * https://github.com/mickpister/elysiumx2-dnis-irc web/src/wizard-script.js.
 *
 * The browser only PREPARES the IRC host parameters. The generated script sets up an IRC container at
 * ~/.elysiumx2-dnis-irc-container/<label>/ with its own BusyBox environment (busybox-root/), completely
 * separate from the Linux/web DNIS container ~/.elysiumx2-dnis/<label>/, starts the IRC service on
 * 127.0.0.1:17780 and registers it with the DNIS router on 127.0.0.1:17777.
 */
object IrcWizard {
    const val IRC_REPO_URL = "https://github.com/mickpister/elysiumx2-dnis-irc.git"
    const val CONTAINER_DIRNAME = ".elysiumx2-dnis-irc-container"
    const val DEFAULT_LABEL = "elysium-hub"
    const val SOLE_ADMIN_NOTICE =
        "Sole root-certificate host admin only: only the holder of the IRC host root certificate / private key can administer this IRC container. No subordinate admins exist."
    const val VOLATILE_FILES_NOTICE =
        "File sharing is volatile and session-scoped (up to 10 MB per file): shared files live only in RAM for the live IRC session and are lost when the session closes or the connection drops, unless the sole root-certificate host admin saves or exports a signed chat snapshot (or enables Auto-Recovery)."
    const val PREPARATION_NOTICE =
        "The browser only prepares the IRC host parameters. Nothing is installed, built or running on this device until you run the IRC Wizard Complete Script in Termux."

    private const val MARK = "ELYSIUM_IRC_EOF"

    fun sanitizeLabel(label: String?): String {
        val clean = (label ?: "").trim().lowercase()
            .replace(Regex("[^a-z0-9-]"), "-")
            .replace(Regex("^-+|-+$"), "")
            .take(32)
        return clean.ifBlank { DEFAULT_LABEL }
    }

    fun normalizePort(port: Int?): Int = if (port != null && port in 1..65535) port else DnisGateway.IRC_PORT

    fun hostAddress(label: String): String = "elysium-irc://" + sanitizeLabel(label) + ".<assigned-on-first-start>"

    private fun heredoc(target: String, body: List<String>): List<String> =
        listOf("cat > \"" + target + "\" <<'" + MARK + "'") + body + listOf(MARK)

    fun exportInstallScript(label: String?, port: Int? = null): DnisWizard.ExportFile {
        val clean = sanitizeLabel(label)
        return DnisWizard.ExportFile(
            filename = "elysiumx2-irc-" + clean + "-install.sh",
            mimeType = "text/x-shellscript",
            content = buildTermuxScript(label, port),
        )
    }

    fun buildTermuxScript(label: String?, port: Int? = null, autoRecovery: Boolean = false): String {
        val l = sanitizeLabel(label)
        val p = normalizePort(port)
        val host = hostAddress(l)
        val lines = ArrayList<String>()
        lines += listOf(
            "#!/usr/bin/env sh",
            "# ============================================================================",
            "# ElysiumX2 DNIS IRC - Wizard Complete Script (Android - Termux)",
            "# Setup daemon for an isolated IRC container earmarked exclusively for IRC chats.",
            "# Host address : " + host,
            "# Container    : \$HOME/" + CONTAINER_DIRNAME + "/" + l + "/",
            "# IRC service  : http://127.0.0.1:" + p + " (separate from the DNIS web container on 17777)",
            "# Auto-Recovery: " + (if (autoRecovery) "ON (signed chat-snapshot.json container snapshots)" else "OFF (volatile chat by default)"),
            "# " + SOLE_ADMIN_NOTICE,
            "# " + VOLATILE_FILES_NOTICE,
            "#",
            "# The ElysiumX2 browser only PREPARED these parameters. This script installs",
            "# dependencies, imports the IRC repository into the isolated container root,",
            "# isolates the root certificate/private key and snapshots inside the container",
            "# sandbox, builds dnis-irc-core and starts the prepackaged IRC service.",
            "# Re-running it is safe: existing keys and snapshots are kept, the repo is updated.",
            "# ============================================================================",
            "set -eu",
            "",
            "step() { printf '\\n==> %s\\n' \"\$1\"; }",
            "",
            "LABEL=\"" + l + "\"",
            "PORT=\"" + p + "\"",
            "CONTAINER_ROOT=\"\$HOME/" + CONTAINER_DIRNAME + "/\$LABEL\"",
            "REPO_DIR=\"\$CONTAINER_ROOT/repo\"",
            "KEYS_DIR=\"\$CONTAINER_ROOT/keys\"",
            "DATA_DIR=\"\$CONTAINER_ROOT/data\"",
            "LOG_DIR=\"\$CONTAINER_ROOT/logs\"",
            "RUN_DIR=\"\$CONTAINER_ROOT/run\"",
            "",
            "step \"1/8 Creating the isolated IRC container root at \$CONTAINER_ROOT\"",
            "mkdir -p \"\$REPO_DIR\" \"\$KEYS_DIR\" \"\$DATA_DIR\" \"\$LOG_DIR\" \"\$RUN_DIR\"",
            "chmod 700 \"\$CONTAINER_ROOT\" \"\$KEYS_DIR\" \"\$DATA_DIR\"",
            "BUSYBOX_ROOT=\"\$CONTAINER_ROOT/busybox-root\"",
            "",
            "step \"1b/8 Setting up the IRC container's own isolated BusyBox environment at \$BUSYBOX_ROOT\"",
            "mkdir -p \"\$BUSYBOX_ROOT/bin\" \"\$BUSYBOX_ROOT/sbin\" \"\$BUSYBOX_ROOT/usr/bin\" \"\$BUSYBOX_ROOT/tmp\" \"\$BUSYBOX_ROOT/etc\" \"\$BUSYBOX_ROOT/home/irc\"",
            "chmod 700 \"\$BUSYBOX_ROOT\"",
            "command -v busybox >/dev/null 2>&1 || pkg install -y busybox || true",
            "BUSYBOX_SRC=\"\$(command -v busybox 2>/dev/null || true)\"",
            "if [ -z \"\$BUSYBOX_SRC\" ] && [ -x /bin/busybox ]; then BUSYBOX_SRC=/bin/busybox; fi",
            "if [ -n \"\$BUSYBOX_SRC\" ]; then",
            "  cp -f \"\$BUSYBOX_SRC\" \"\$BUSYBOX_ROOT/bin/busybox\"",
            "  chmod 700 \"\$BUSYBOX_ROOT/bin/busybox\"",
            "  for applet in \$(\"\$BUSYBOX_ROOT/bin/busybox\" --list 2>/dev/null); do",
            "    case \"\$applet\" in busybox|\"\") ;; *) ln -sf busybox \"\$BUSYBOX_ROOT/bin/\$applet\" ;; esac",
            "  done",
            "  BUSYBOX_MODE=\"busybox\"",
            "  echo \"BusyBox installed into the IRC container: \$BUSYBOX_ROOT/bin/busybox\"",
            "else",
            "  BUSYBOX_MODE=\"native-fallback\"",
            "  echo \"BusyBox is not available: the IRC container runs in its own isolated directory sandbox (native fallback).\"",
            "fi",
            "cat > \"\$BUSYBOX_ROOT/etc/irc-container-env\" <<EOF",
            "# IRC-specific BusyBox container environment (separate from the Linux/web DNIS container)",
            "IRC_CONTAINER_ROOT=\$CONTAINER_ROOT",
            "IRC_NETWORK_INTEGRATION_ID=" + host,
            "IRC_SERVICE=irc",
            "IRC_PROTOCOL=elysium-irc",
            "BUSYBOX_MODE=\$BUSYBOX_MODE",
            "HOME=\$BUSYBOX_ROOT/home/irc",
            "TMPDIR=\$BUSYBOX_ROOT/tmp",
            "EOF",
            "chmod 600 \"\$BUSYBOX_ROOT/etc/irc-container-env\"",
            "",
        )
        lines += heredoc("\$CONTAINER_ROOT/container.json", listOf(
            "{",
            "  \"schema\": \"elysiumx2-dnis-irc-container/1\",",
            "  \"purpose\": \"isolated container earmarked exclusively for IRC chats\",",
            "  \"label\": \"" + l + "\",",
            "  \"hostAddress\": \"" + host + "\",",
            "  \"networkIntegrationId\": \"" + host + "\",",
            "  \"service\": \"irc\",",
            "  \"protocol\": \"elysium-irc\",",
            "  \"busyboxRoot\": \"busybox-root/\",",
            "  \"isolatedFrom\": \"~/.elysiumx2-dnis/<label> (Linux/web DNIS container: separate filesystem, keys, memory and privileges)\",",
            "  \"dnisRouter\": \"http://127.0.0.1:17777/api/register-service\",",
            "  \"port\": " + p + ",",
            "  \"autoRecovery\": " + (if (autoRecovery) "true" else "false") + ",",
            "  \"soleAdmin\": \"SOLE_ROOT_CERT_HOST_ONLY:NO_SUBORDINATE_ADMINS\"",
            "}",
        ))
        lines += listOf(
            "",
            "step \"2/8 Installing dependencies (git, nodejs, Rust/cargo)\"",
            "pkg update -y || true",
            "pkg install -y git nodejs-lts rust curl || pkg install -y git nodejs rust curl",
            "if ! command -v cargo >/dev/null 2>&1 && [ -f \"\$HOME/.cargo/env\" ]; then . \"\$HOME/.cargo/env\"; fi",
            "",
            "step \"3/8 Importing " + IRC_REPO_URL + " into the container\"",
            "if [ -d \"\$REPO_DIR/.git\" ]; then",
            "  git -C \"\$REPO_DIR\" fetch --all --prune && git -C \"\$REPO_DIR\" reset --hard origin/main",
            "else",
            "  rm -rf \"\$REPO_DIR\"",
            "  git clone --branch main \"" + IRC_REPO_URL + "\" \"\$REPO_DIR\"",
            "fi",
            "",
            "step \"4/8 Building dnis-irc-core (Rust release)\"",
            "( cd \"\$REPO_DIR\" && cargo build --release --manifest-path rust-core/Cargo.toml )",
            "",
            "step \"5/8 Root identity\"",
            "echo \"The IRC core generates and persists its own Ed25519 root identity (root certificate + private key, chmod 600) in \$DATA_DIR on first start unless keys/ already holds the host root key.\"",
            "echo \"" + SOLE_ADMIN_NOTICE + "\"",
            "step \"5b/8 Clearing the clipboard\"",
            "if command -v termux-clipboard-set >/dev/null 2>&1; then termux-clipboard-set \"\" 2>/dev/null || true; fi",
            "echo \"Also clear your keyboard / operating-system clipboard history.\"",
            "",
            "step \"6/8 Writing the container launcher (runs the prepackaged IRC service inside the sandbox)\"",
        )
        lines += heredoc("\$CONTAINER_ROOT/start-irc.sh", listOf(
            "#!/usr/bin/env sh",
            "set -eu",
            "CONTAINER_ROOT=\"\$(cd \"\$(dirname \"\$0\")\" && pwd)\"",
            "export HOST=127.0.0.1",
            "export PORT=\"@@PORTDEFAULT@@\"",
            "export DNIS_IRC_LABEL=\"" + l + "\"",
            "export DNIS_IRC_STATE_DIR=\"\$CONTAINER_ROOT/data\"",
            "export DNIS_IRC_KEYS_DIR=\"\$CONTAINER_ROOT/keys\"",
            "export DNIS_IRC_AUTO_RECOVERY=\"" + (if (autoRecovery) "1" else "0") + "\"",
            "export DNIS_IRC_CORE_BIN=\"\$CONTAINER_ROOT/repo/rust-core/target/release/dnis-irc-core\"",
            "export DNIS_IRC_BUSYBOX_ROOT=\"\$CONTAINER_ROOT/busybox-root\"",
            "export DNIS_ROUTER_URL=\"@@ROUTERDEFAULT@@\"",
            "# Run inside this IRC container's own BusyBox environment (isolated from the Linux/web DNIS container).",
            "if [ -x \"\$DNIS_IRC_BUSYBOX_ROOT/bin/busybox\" ]; then",
            "  export PATH=\"\$DNIS_IRC_BUSYBOX_ROOT/bin:\$PATH\"",
            "  export TMPDIR=\"\$DNIS_IRC_BUSYBOX_ROOT/tmp\"",
            "fi",
            "cd \"\$CONTAINER_ROOT/repo\"",
            "exec node web/src/cli.js \"\$@\"",
        ))
        lines += listOf("chmod 700 \"\$CONTAINER_ROOT/start-irc.sh\"")
        lines += heredoc("\$CONTAINER_ROOT/stop-irc.sh", listOf(
            "#!/usr/bin/env sh",
            "CONTAINER_ROOT=\"\$(cd \"\$(dirname \"\$0\")\" && pwd)\"",
            "if [ -f \"\$CONTAINER_ROOT/run/irc.pid\" ]; then",
            "  kill \"\$(cat \"\$CONTAINER_ROOT/run/irc.pid\")\" 2>/dev/null || true",
            "  rm -f \"\$CONTAINER_ROOT/run/irc.pid\"",
            "  echo \"DNIS IRC container stopped.\"",
            "else",
            "  echo \"DNIS IRC container is not running.\"",
            "fi",
        ))
        lines += listOf(
            "chmod 700 \"\$CONTAINER_ROOT/stop-irc.sh\"",
            "",
            "step \"7/8 Starting the separate IRC daemon on 127.0.0.1:\$PORT\"",
            "if [ -f \"\$RUN_DIR/irc.pid\" ] && kill -0 \"\$(cat \"\$RUN_DIR/irc.pid\")\" 2>/dev/null; then",
            "  echo \"IRC daemon already running (pid \$(cat \"\$RUN_DIR/irc.pid\")); restarting to apply updates.\"",
            "  sh \"\$CONTAINER_ROOT/stop-irc.sh\" >/dev/null 2>&1 || true",
            "  sleep 1",
            "fi",
            "PORT=\"\$PORT\" nohup sh \"\$CONTAINER_ROOT/start-irc.sh\" > \"\$LOG_DIR/irc.log\" 2>&1 &",
            "echo \$! > \"\$RUN_DIR/irc.pid\"",
            "i=0",
            "while [ \$i -lt 30 ]; do",
            "  if curl -fsS \"http://127.0.0.1:\$PORT/api/identity\" >/dev/null 2>&1; then break; fi",
            "  i=\$((i + 1)); sleep 1",
            "done",
            "chmod 600 \"\$DATA_DIR\"/* 2>/dev/null || true",
            "# Register with the local DNIS router (the IRC server also auto-registers and retries).",
            "curl -fsS -X POST \"\${DNIS_ROUTER_URL:-http://127.0.0.1:17777}/api/register-service\" -H 'content-type: application/json' \\",
            "  -d \"{\\\"service\\\":\\\"irc\\\",\\\"endpoint\\\":\\\"http://127.0.0.1:\$PORT\\\",\\\"protocol\\\":\\\"elysium-irc\\\"}\" >/dev/null 2>&1 || true",
            "",
            "step \"8/8 Done\"",
            "echo \"Isolated IRC container : \$CONTAINER_ROOT\"",
            "echo \"Root keys (isolated)   : \$KEYS_DIR\"",
            "echo \"BusyBox environment    : \$BUSYBOX_ROOT\"",
            "echo \"Prepackaged IRC site   : http://127.0.0.1:\$PORT\"",
            "echo \"Stop later with        : sh \$CONTAINER_ROOT/stop-irc.sh\"",
            "echo \"Start later with       : sh \$CONTAINER_ROOT/start-irc.sh\"",
            "",
        )
        return lines.joinToString("\n")
            .replace("@@PORTDEFAULT@@", "$" + "{PORT:-" + p + "}")
            .replace("@@ROUTERDEFAULT@@", "$" + "{DNIS_ROUTER_URL:-http://127.0.0.1:17777}")
    }
}
