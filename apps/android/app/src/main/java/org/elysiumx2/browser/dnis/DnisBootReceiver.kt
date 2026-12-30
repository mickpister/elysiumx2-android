package org.elysiumx2.browser.dnis

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Auto-starts the in-app DNIS & IRC foreground service on device boot or app update. */
class DnisBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            runCatching { DnisForegroundService.start(context) }
        }
    }
}
