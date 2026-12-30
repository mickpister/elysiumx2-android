package org.elysiumx2.browser.dnis

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import org.elysiumx2.browser.MainActivity
import org.elysiumx2.browser.R
import java.io.File

class DnisForegroundService : Service() {
    companion object {
        const val CHANNEL_ID = "elysiumx2_dnis_daemon"
        const val NOTIFICATION_ID = 17777
        const val ACTION_START = "org.elysiumx2.browser.dnis.START"
        const val ACTION_STOP = "org.elysiumx2.browser.dnis.STOP"

        fun start(context: Context) {
            val intent = Intent(context, DnisForegroundService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, DnisForegroundService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Thread {
                InAppDnisDaemon.stop()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }.start()
            return START_NOT_STICKY
        }
        ensureChannel()
        startForeground(NOTIFICATION_ID, buildNotification())
        val dir = File(filesDir, "elysium-dnis-persistent/containers/mobile")
        Thread {
            InAppDnisDaemon.start(dir)
        }.start()
        return START_STICKY
    }

    override fun onDestroy() {
        InAppDnisDaemon.stop()
        super.onDestroy()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java) ?: return
            if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "ElysiumX² DNIS & IRC Daemon",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Keeps the local DNIS router (17777) and IRC daemon (17780) running in-app."
                }
                mgr.createNotificationChannel(ch)
            }
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("ElysiumX² DNIS & IRC Daemon")
            .setContentText("Listening locally on 127.0.0.1:17777 (DNIS) and 17780 (IRC)")
            .setSmallIcon(R.mipmap.ic_launcher)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }
}
