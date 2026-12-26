package shuzilm.sample

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Shader
import android.net.ConnectivityManager
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.telephony.TelephonyManager
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import org.json.JSONObject
import java.lang.reflect.Modifier
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Calendar
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.zip.Deflater
import kotlin.random.Random

// Pure-Kotlin replacement for shuzilm libdu.so v9.0.7 `query`: the mdna report that returns the device's DU id.
// Everything here was recovered from the Coolapk 16.7.5 build of libdu.so ("libdu sub_xxx" = function offsets in it).
//
// Value encodings (the modes of libdu's put helper sub_120fac):
//   raw          the value as is
//   mode 2 / 3   DuCodec.enc: every char rotated within printable ASCII, then shuffled
//   mode 10      putTwin: enc of the value with one char dropped, and its checksum under "s" + key (as foO / sfOo)
// All three take a parameter P from the report's own time string 2cO (DuCodec.param), so one report shares one P.

object DuClient {

    private const val API_KEY = "<COOLAPK_APIKEY>" // Coolapk's key, passed to libdu at init (redacted in this copy)
    private const val PKG = "com.coolapk.market"
    private const val HOST_VERSION_NAME = "<HOST_VERSION_NAME>" // the host app version the report claims
    private const val HOST_VERSION_CODE = 0
    private const val LIBDU_MD5 = "505dd0772f02cb4baf61bb225369cf14" // libdu sub_11b160 (ne8): MD5 of the loaded libdu.so
    // libdu sub_ec934 (zvW): the canvas text and background image
    private const val CANVAS_TEXT = "k\u956aR!\u0639\u062f\u062f.\u30c6" // escaped on purpose: the string mixes RTL Arabic, which editors reorder visually
    private const val CANVAS_PNG =
        "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAgY0hSTQAAeiYAAICEAAD6AAAAgOgAAHUwAADqYAAAOpgAABdwnLpRPAAAAJRJREFUeF7t14ENgCAMAEHYf9luAIE1/kwcQKt9bs/MWeXrvYDyvcoP/79+L8AvYAdYguU9YAmWpy+DzgEOQk6CKqACLMACLFDeAypQnj4LsAALsIAKqAALsAALlPeACpSnzwIswAIsoAIqwAIswALlPaAC5emzAAuwAAuogAqwAAuwQHkPqEB5+izAAizAAipQr8AFbLYDlUATJCcAAAAASUVORK5CYII="

    // libdu sub_f0158 (52J): the lstat'ed paths
    private val STAT_PATHS = listOf(
        "/sdcard", "/system/lib", "/system/lib64", "/system/bin", "/sys/block",
        "/vendor/lib", "/dev/null", "/dev/block", "/storage/emulated/0", "/system/vendor"
    )

    // libdu sub_8d0fc: emulator properties (BlueStacks, MuMu, MEmu, Droid4X, Nox, ...), each under its own key
    private val EMU_PROP_FIELDS = listOf(
        "i9d" to "bst.machine_id", "VUZ" to "nemud.player_uuid", "AJU" to "phone.mechineid",
        "fez" to "ro.microvirt.hmac", "OQE" to "ro.droid4x.host.mac", "ySX" to "bst.config.machineId",
        "GQd" to "persist.nox.device_id", "3Ky" to "sys.mac.address", "wv6" to "persist.nox.wifimac",
        "az6" to "redf.mathinecode", "67I" to "ro.boot.deviceid", "pc4" to "sys.usb.vserialno",
        "9WL" to "vmprop.androidid", "dga" to "vmprop.ip"
    )

    // libdu sub_5db78: vendor ad ids (OAIDs) the SDK's Java side keeps in <pkg>_prefs (key MD5(name), raw value;
    // native code only reads them), each sent mode 3; otime goes raw under za7
    private val VENDOR_ID_FIELDS = listOf(
        "fV5" to "asaid", "JCE" to "suaid", "CVi" to "mzaid", "dHR" to "nbaid", "vuS" to "gaid", "hJ7" to "hwaid",
        "B5W" to "hrid", "VcZ" to "laid", "CQH" to "voaid", "mZF" to "opaid", "mSa" to "sanl", "hpJ" to "xmid",
        "dTr" to "onepid", "oeH" to "mtid", "xsh" to "zteid", "IeP" to "fmid", "KjD" to "ssuid", "hiK" to "pzid",
        "K4N" to "cpid", "NZR" to "ebkd", "LhL" to "exoid"
    )

    // libdu sub_776f8: stat times of these paths
    private val STAT_TIME_FIELDS = listOf(
        "aFw" to "/data/system", "Bos" to "/sdcard/Android/data/.nomedia", "IAI" to "/storage/emulated/0/DCIM",
        "IJK" to "/storage/emulated/0", "QNw" to "/sdcard/Android/data/com.google.android.gms", "ura" to "/storage/self/primary"
    )

    // libdu sub_10da8c: MACs that mean "no real MAC"
    private val BAD_MACS = setOf("11:22:33:44:55:66", "00:00:00:00:00:00", "00:90:4c:11:22:33", "02:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

    // libdu sub_102638 list 2 (Z5q): auto-clicker apps, one digit each
    private val CLICKER_PACKAGES = listOf(
        "com.cygery.repetitouch.pro", "com.cyjh.mobileanjian", "com.touchsprite.android",
        "com.cjzs123.zhushou", "com.touchspriteent.android", "com.zidongdianji",
        "org.autojs.autojspro", "org.autojs.autojs", "com.zdanjian.zdanjian",
        "com.zdnewproject", "com.ifengwoo.zyjdkj", "com.angel.nrzs",
        "com.cyjh.mobileanjian.vip", "com.shumai.shudaxia", "fun.tooling.clicker.cn",
        "com.dianjiqi", "com.miaodong.autoactionssss", "com.mxz.wxautojiafujinderen",
        "com.touchelf.app", "com.stardust.scriptdroid", "com.adinall.autoclick",
        "com.i_cool.auto_clicker", "com.kongshan.aidianji", "com.xptech.catclicker",
        "com.tingniu.autoclick", "com.yicu.yichujifa", "com.smallyin.autoclick",
        "com.ksxkq.autoclick", "com.x2.clicker", "com.scott.autoclickhelper",
        "com.auyou.auyouwzs"
    )

    // libdu sub_102638 list 1 (0R1): root manager apps, one digit each
    private val ROOT_PACKAGES = listOf(
        "eu.chainfire.supersu", "com.noshufou.android.su", "com.noshufou.android.su.elite",
        "com.koushikdutta.superuser", "com.thirdparty.superuser", "com.yellowes.su",
        "com.fox2code.mmm", "io.github.vvb2060.magisk", "com.kingroot.kinguser",
        "com.kingo.root", "com.smedialink.oneclickroot", "com.zhiqupk.root.global",
        "com.alephzain.framaroot", "me.weishu.kernelsu"
    )

    // libdu sub_102638 list 3 (y3z): hook / hiding / virtual-app tools, one digit each
    private val HOOK_PACKAGES = listOf(
        "com.topjohnwu.magisk", "io.github.huskydg.magisk", "de.robv.android.xposed.installer",
        "org.meowcat.edxposed.manager", "org.lsposed.manager", "org.lsposed.lspatchs", "com.saurik.substrate",
        "moe.shizuku.privileged.api", "com.tsng.hidemyapplist", "com.tsng.hidemyroot", "me.weishu.exp",
        "top.canyie.dreamland.manager", "io.va.exposed", "io.va.exposed64", "io.virtualapp.sandvxposed64"
    )

    // libdu sub_102638 list 0 (sir): device-spoofing tools, one digit each
    private val SPOOF_PACKAGES = listOf(
        "com.yztc.studio.plugin", "com.soft.apk008v", "com.uwish.app", "zpp.wjy.xxsq", "zap.fh.wipe",
        "com.sollyu.xposed.hook.model", "com.soft.apk008Tool", "com.doubee.ig", "com.variable.apkhook",
        "com.addeasy.fastest", "com.xenice.mask", "com.shyl.artifact", "com.android1500.androidfaker"
    )

    // libdu sub_e5cc0 (QgA): stat'ed su paths; then `which su`
    private val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/system/sbin/su", "/sbin/su", "/vendor/bin/su", "/su/bin/su",
        "/system/sd/xbin/su", "/data/local/su", "/su", "/data/local/xbin/su", "/data/local/bin/su",
        "/system/bin/failsafe/su", "/system/bin/.ext/su", "/system/usr/we-need-root/su", "/dev/su", "/system/bin/.ext/.su",
        "/system/etc/.installed_su_daemon", "/system/etc/.has_su_daemon", "/system/xbin/sugote", "/system/xbin/sugote-mksh",
        "/system/xbin/supolicy", "/system/etc/init.d/99SuperSUDaemon", "/system/.supersu", "/product/bin/su",
        "/apex/com.android.runtime/bin/su", "/apex/com.android.art/bin/su", "/system_ext/bin/su", "/system/xbin/bstk/su",
        "/system/app/SuperUser/SuperUser.apk", "/system/app/Superuser.apk", "/odm/bin/su", "/vendor/xbin/su", "/cache/su",
        "/data/su", "/system/bin/cph_su", "/dev/com.koushikdutta.superuser.daemon", "/system/xbin/daemonsu", "/sbin/.mianju",
        "/sbin/nvsu", "/system/bin/.hid/su", "/system/addon.d/99-magisk.sh"
    )

    // libdu sub_1057e4 (xHX): Magisk / LSPosed / EdXposed / Taichi / Dreamland / Xposed files, one digit each
    private val FRAMEWORK_FILES = listOf(
        "/sbin/.magisk", "/sbin/magiskinit", "/sbin/magisk", "/system/bin/magisk", "/sbin/.magisk/modules/riru_lsposed",
        "/data/adb/lspd", "/sbin/.magisk/modules/zygisk_lsposed", "/sbin/.magisk/modules/riru_edxposed",
        "/data/misc/riru/modules/edxp", "/data/adb/riru/modules/edxp.prop", "/sbin/.magisk/modules/taichi", "/data/misc/taichi",
        "/sbin/.magisk/modules/dreamland", "/data/misc/riru/modules/dreamland", "/data/adb/riru/modules/dreamland",
        "/system/bin/app_process.orig", "/system/xposed.prop", "/system/framework/XposedBridge.jar",
        "/system/bin/app_process_zposed", "/system/framework/ZposedBridge.jar", "/system/lib/libxposed_art.so",
        "/cache/.disable_magisk", "/dev/magisk/img", "/cache/magisk.log", "/data/adb/magisk", "/system/etc/init/magisk",
        "/system/etc/init/magisk.rc", "/data/magisk.apk", "/system/lib/libzposed_art.so",
        "/system/lib64/libxposed_art.so.no_orig", "/system/lib64/libxposed_art.so", "/system/lib/libxposed_art.so.no_orig",
        "/data/adb/riru/modules/lspd"
    )

    // libdu sub_101f68 (Chh): virtual-camera files in the camera folder
    private val VCAM_FILES = listOf("disable.jpg", "no-silent.jpg", "no_toast.jpg", "private_dir.jpg", "force_show.jpg", "1000.bmp", "virtual.mp4")

    // libdu sub_101738 (5mZ): TLS methods that turn native when hooked, one bit each
    private val SSL_METHODS = listOf(
        "com.android.org.conscrypt.TrustManagerImpl" to "checkServerTrusted",
        "com.android.org.conscrypt.TrustManagerImpl" to "checkTrusted",
        "com.android.org.conscrypt.TrustManagerImpl" to "checkTrustedRecursive",
        "com.android.org.conscrypt.TrustManagerImpl" to "verifyChain",
        "javax.net.ssl.SSLContext" to "init",
        "javax.net.ssl.TrustManagerFactory" to "getTrustManagers",
        "javax.net.ssl.HttpsURLConnection" to "setDefaultHostnameVerifier",
        "android.security.net.config.NetworkSecurityTrustManager" to "checkPins",
        "com.android.org.conscrypt.OpenSSLSocketImpl" to "verifyCertificateChain",
        "com.android.org.conscrypt.ConscryptFileDescriptorSocket" to "verifyCertificateChain",
        "com.android.org.conscrypt.CertPinManager" to "isChainValid"
    )

    // libdu sub_10251c (D32): camera methods that turn native when hooked (a virtual camera) and their bits;
    // v9.0.7 no longer checks Camera.startPreview (bit 4)
    private val CAMERA_METHODS = listOf(
        Triple("android.hardware.Camera", "setPreviewCallback", 1),
        Triple("android.hardware.Camera", "setPreviewCallbackWithBuffer", 2),
        Triple("android.hardware.camera2.impl.CameraDeviceImpl", "createCaptureSession", 8),
        Triple("android.media.ImageReader", "newInstance", 16)
    )

    // libdu sub_17eeb4 has auni.telecome.cn; some ad-block lists drop it, so both report hosts are asked
    // and the first id back wins
    private val HOSTS = listOf("https://auni.telecome.cn", "https://global-auni.checktrustworthiness.com")

    // Blocking network call. Returns the DU... id, or null when the server refuses (all-zero id) or anything fails.
    fun query(context: Context, previousId: String? = null): String? = runCatching {
        val payload = buildPayload(context.applicationContext, previousId).toString()
        // p: libdu sub_17cdc0, MD5 of the package name + "." + a key hardcoded (encrypted) in the .so;
        // h: "0" on a first report, libdu sends MD5(n_a + ".889e0b01") once it has an id
        val path = "/a/mdna/report?v=8.7&t=m&p=${DuCodec.md5Upper("$PKG.37be8a1ee106979a")}" +
                "&r=${UUID.randomUUID().toString().replace("-", "")}&n=0&l=2&h=0"
        val body = DuCodec.xor(deflate(payload.toByteArray()))
        val pool = Executors.newFixedThreadPool(HOSTS.size)
        try {
            // invokeAny: the first task that returns without throwing; the other is cancelled
            pool.invokeAny(HOSTS.map { host -> Callable { report(host + path, body) ?: error("no id from $host") } })
        } finally {
            pool.shutdownNow()
        }
    }.getOrNull()

    // One POST. The reply is XOR'd JSON: err, the id (n_a, else cdd), and more the SDK would keep (see buildPayload's end)
    private fun report(url: String, body: ByteArray): String? {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 30000
            readTimeout = 30000
            doOutput = true
            setRequestProperty("Content-Length", body.size.toString())
        }
        try {
            conn.outputStream.use { it.write(body) }
            if (conn.responseCode != 200) return null
            val reply = JSONObject(String(DuCodec.xor(conn.inputStream.use { it.readBytes() })))
            if (reply.optString("err") != "0") return null
            return reply.optString("n_a").ifEmpty { reply.optString("cdd") }.takeIf { it.isNotEmpty() && !it.all { c -> c == '0' } }
        } finally {
            conn.disconnect()
        }
    }

    private fun deflate(data: ByteArray): ByteArray {
        val d = Deflater() // zlib framing, same as libz compress()
        d.setInput(data)
        d.finish()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (!d.finished()) out.write(buf, 0, d.deflate(buf))
        d.end()
        return out.toByteArray()
    }

    // libdu sub_776f8 and the builders it calls. What is sent is the minimum the server answers with an id; every
    // other field libdu sends is below, commented out, with the safe value of each check.
    @SuppressLint("HardwareIds")
    @Suppress("UNUSED_VARIABLE") // t0, pkgInfo, net and tm feed the commented-out fields
    private fun buildPayload(ctx: Context, previousId: String?): JSONObject {
        val t0 = SystemClock.elapsedRealtime()
        val androidId = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
        val pkgInfo = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        val nowMs = System.currentTimeMillis()
        // 2cO as libdu prints clock_gettime(CLOCK_REALTIME): "%ld.%ld", nanoseconds not zero-padded. Java has no
        // nanosecond wall clock, so the sub-millisecond digits come from the monotonic clock
        val nsec = (nowMs % 1000 * 1_000_000 + SystemClock.elapsedRealtimeNanos() % 1_000_000).coerceAtLeast(1)
        val time = "${nowMs / 1000}.$nsec"
        val p = DuCodec.param(time)
        val net = networkCaps(ctx)
        val tm = ctx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        val sha1 = DuCodec.hashHexUpper("SHA-1", androidId)
        return JSONObject().apply {
            // identity (the server links devices mainly on these)
            put("foO", DuCodec.enc(DuCodec.dropChar(androidId, p), p)) // ANDROID_ID, mode 10 with sfOo
            put("sfOo", DuCodec.checksum(androidId, p))
            put("P1J", DuCodec.fakeMac(sha1)) // libdu's stand-in MAC from SHA-1(ANDROID_ID); later reports send the reply's o_a
            put("AYk", DuCodec.fakeMac(sha1))
            previousId?.let { put("ubF", it) } // the last id (libdu pref n_a)
            put("dLH", DuCodec.enc(bootUuid(ctx), p)) // libdu pref boot_uuid: random, once per install (mIS is the kernel's boot_id)

            // SDK and protocol; without 3mS / AAA / BBB the server answers empty
            put("75c", API_KEY)
            put("DUv", PKG)
            put("3mS", "v9.0.7")
            put("AAA", "v1.0")
            put("BBB", "v1.0")
            put("UOv", DuCodec.enc(bootTime(), p))
            put("2cO", time) // the report's time; its last 3 digits are also the encoding parameter p

            // device
            // libdu sub_10bdb8 / sub_10be50: native ro.product.manufacturer / ro.product.model, each key only when non-empty
            prop("ro.product.manufacturer", "").takeIf { it.isNotEmpty() }?.let { put("R37", it) }
            prop("ro.product.model", "").takeIf { it.isNotEmpty() }?.let { put("R3d", it) }
            put("R41", Build.VERSION.RELEASE)
            put("SAN", Build.VERSION.SDK_INT)

            // ---- the rest of libdu's mdna payload, not sent ----

            // system properties and settings
            // put("R53", prop("ro.debuggable", "0"))
            // put("R63", prop("init.svc.adbd", "stopped"))
            // put("Ra", prop("gsm.sim.state", "").substringBefore(','))
            // prop("gsm.operator.numeric", "").takeIf { it.isNotEmpty() }?.let { put("R5a", it) }
            // prop("net.hostname", "").takeIf { it.isNotEmpty() }?.let { put("R1e", DuCodec.enc(it, p)) }
            // put("S6e", readFirstLine("/sys/fs/selinux/enforce")?.toIntOrNull() ?: 1)
            // put("fPV", "${Locale.getDefault().country},${Locale.getDefault().language}")
            // put("h6Z", "酷安") // getApplicationLabel; a reimplementation would give its own name away

            // files and fingerprints
            // put("ibF", DuCodec.enc(statfsId(), p))
            // put("52J", DuCodec.enc(STAT_PATHS.joinToString(",") { lstatId(it) }, p))
            // put("YWu", hosts())
            // fontsListMd5()?.let { put("w91", it) }
            // systemLibMd5()?.let { put("gEd", it) }
            // fileMd5("/system/lib64/libcutils.so")?.let { put("5Tv", DuCodec.enc(it, p)) }
            // readFirstLine("/proc/sys/kernel/random/boot_id")?.let { put("mIS", DuCodec.enc(it, p)) }
            // readFirstLine("/sys/block/mmcblk0/device/serial")?.let { put("p1m", DuCodec.enc(it, p)) } // eMMC serial, unreadable on most phones
            // readFirstLine("/sys/devices/soc0/serial_number")?.let { put("GZY", DuCodec.enc(it, p)) } // SoC serial
            // readPrefix("/sys/block/mmcblk0/device/cid", 32)?.let { put("dJs", DuCodec.enc(it, p)) } // eMMC CID
            // STAT_TIME_FIELDS.forEach { (key, path) -> statTimes(path)?.let { put(key, DuCodec.enc(it, p)) } }
            // statTimes("/data/data/${ctx.packageName}/shared_prefs", mtime = false)?.let { put("KyU", DuCodec.enc(it, p)) }
            // canvasMd5()?.let { put("zvW", DuCodec.enc(it, p)) }
            // put("G8U", memAndStorage(p))
            // put("K5f", DuCodec.md5Upper(time + android.os.Process.myPid() + Random.nextInt(Int.MAX_VALUE) + android.os.Process.myTid())) // per-report id (libdu sub_7589c)

            // network
            // put("iYB", (activeLinkInfo(ctx, true, p) ?: JSONObject()).apply { // libdu sub_cf604
            //     put("AWo", DuCodec.enc(listOf(10, 9, 8, 6, 5, 4, 3, 2, 1, 0).joinToString("") { if (net?.hasTransport(it) == true) "1" else "0" }, p))
            //     Regex("""\[ Transports: (\S+) Capabilities:""").find(net.toString())?.let { put("mch", DuCodec.enc(it.groupValues[1], p)) }
            //     put("8tS", net?.linkDownstreamBandwidthKbps ?: 0)
            //     put("Hsz", net?.linkUpstreamBandwidthKbps ?: 0)
            // })
            // put("7S2", allLinkInfo(ctx, p)) // libdu sub_cf190: {"0": {txo, Zne, MCN}, ...} for getAllNetworks()
            // dhcpIp(ctx)?.let { put("wSK", it) }
            // activeNetworkInfo(ctx)?.let { ni -> put("zpA", ni.typeName); ni.subtypeName?.takeIf { it.isNotEmpty() }?.let { put("ozK", it) } }
            // put("J7w", mobileDataEnabled(ctx, tm))

            // hardware and telephony ids, mostly unreadable to apps on recent Android (P1J / AYk stand in for the MACs)
            // putTwin("41j", wlanMac(), p); putTwin("nyx", ipLinkMac("wlan1"), p); putTwin("M96", ipLinkMac("p2p0"), p)
            // putTwin("fM0", factoryMac(), p)
            // imei(tm)?.let { putTwin("p92", it, p) } // READ_PHONE_STATE, refused to apps from Android 10
            // if (Build.VERSION.SDK_INT >= 26) runCatching { tm?.imei }.getOrNull()?.let { putTwin("3J5", it, p) } // same gate
            // dataNetworkType(tm)?.let { put("LkB", it) } // READ_PHONE_STATE
            // put("JPd", tm?.simOperator?.takeIf { it.isNotEmpty() } ?: "0")
            // put("bf7", tm?.networkOperator?.takeIf { it.isNotEmpty() } ?: "0")
            // put("4VP", tm?.simState ?: 0)
            // settingsString(ctx, "oaid")?.let { put("IOe", DuCodec.enc(it, p)) }
            // settingsGlobal(ctx, "pps_oaid")?.let { put("q6I", DuCodec.enc(it, p)) } // Huawei
            // VENDOR_ID_FIELDS: a reimplementation has no Java side collecting them

            // environment checks, with the safe value of each
            // settingsGlobal(ctx, "adb_enabled")?.let { put("c2O", it) } // "0"
            // settingsGlobal(ctx, "stay_on_while_plugged_in")?.let { put("PV8", it) } // "0"
            // put("y3z", packageDigits(ctx, HOOK_PACKAGES)) // "0"
            // put("sir", packageDigits(ctx, SPOOF_PACKAGES)) // "0"
            // put("xHX", checkFrameworks(ctx)) // "0" on a clean device
            // put("bzt", checkTelephonyHook()) // "0000"
            // put("Xl9", checkVirtualCamera()) // "0000"
            // put("qH9", checkDataDir(ctx)) // "0"
            // put("wlM", usbState(ctx)) // 0
            // put("QVn", permissionMask(ctx)) // 0
            // put("Z5q", packageDigits(ctx, CLICKER_PACKAGES)) // "0"
            // put("0R1", packageDigits(ctx, ROOT_PACKAGES)) // "0"
            // put("QgA", checkSu()) // 0
            // put("Chh", checkCameraFolder()) // 0
            // put("D32", checkCameraHook()) // 0
            // put("0KQ", checkTrustManager()) // 0
            // put("5mZ", checkSslHook()) // 0
            // put("ZZA", if (listOf("tun0", "ppp0", "tap0").any { File("/sys/class/net/$it").exists() }) 1 else 0) // a VPN is up; 0
            // tracerPid()?.let { put("iZS", it) } // 0
            // accessibilityServices(ctx)?.let { put("yzW", DuCodec.enc(it, p)) } // not sent (none enabled)
            // userCaCerts()?.let { put("Q23", it) } // not sent (no user-installed CA)
            // EMU_PROP_FIELDS.forEach { (key, name) -> prop(name, "").takeIf { it.isNotEmpty() }?.let { put(key, DuCodec.enc(it, p)) } } // not sent

            // app and SDK constants
            // put("EV2", HOST_VERSION_NAME)
            // put("Zrs", HOST_VERSION_CODE)
            // put("h8h", if (Build.VERSION.SDK_INT >= 28) pkgInfo.longVersionCode else @Suppress("DEPRECATION") pkgInfo.versionCode.toLong())
            // put("Qg1", pkgInfo.firstInstallTime)
            // put("LMi", pkgInfo.lastUpdateTime)
            // put("GVp", "DefaultChannel")
            // put("ne8", LIBDU_MD5)
            // put("msg", JSONObject().put("custom", "")) // the host's custom JSON; Coolapk passes {"custom":""}
            // put("fxb", timingMetric())
            // put("Db2", 2)
            // put("cHo", 0)
            // put("B3k", SystemClock.elapsedRealtime() - t0) // ms spent building the payload

            // Also in libdu's payload, but from state its own earlier reports leave, so never in a first report
            // (checked in the harness with a faked reply and a second query):
            //   dGh   pref ndcd: the ANDROID_ID of the first report (mode 3)
            //   kWV   pref mtr: the last report's "K5f,transport,fallback used,ms to fallback,ms total" (mode 2)
            //   wHp   pref aid / cache file e2dfcfaa: the reply's aid
            //   nAt   pref nctl, else cache file eae6ff4a
            //   w5v   pref pkcg, written by a later report: 0 / 1 / 2 = our package found in
            //         getPackagesHoldingPermissions(INTERNET) with matching / different install times / not listed
            //   2mV   the reply's dlab, kept in <pkg>_dna device_label, AES/ECB-decrypted with MD5("<pkg>.54bc01a66a")[:16]
            //   v1X   /sdcard/.o_a, which any app's SDK writes by shell echo once a reply carries o_a: a cross-app id
            //   3k9, 8N4  1 and the kept id (pref n_a, else cache file e2308fa0) when pref fut, the firstInstallTime
            //         recorded on the SDK's first run, no longer matches: prefs restored into a fresh install
            //   My2   config partnerCode (Coolapk passes none)
        }
    }

    // libdu sub_eb068 (UOv): when the device booted, CLOCK_REALTIME - CLOCK_BOOTTIME as "%ld.%ld" (nanoseconds
    // not zero-padded)
    private fun bootTime(): String {
        val ns = System.currentTimeMillis() * 1_000_000 - SystemClock.elapsedRealtimeNanos()
        return "${ns / 1_000_000_000}.${ns % 1_000_000_000}"
    }

    // libdu sub_cc4c8 (G8U): MYA = "MemTotal,MemFree" in kB (looked for in /proc/meminfo's first 5 lines),
    // H4S = "%f,%f" of /data's total and available GiB
    private fun memAndStorage(p: Int): JSONObject = JSONObject().apply {
        runCatching {
            val lines = File("/proc/meminfo").bufferedReader().useLines { it.take(5).toList() }
            fun kb(line: String, name: String) = Regex("""^$name: *(\d+) kB""").find(line)?.groupValues?.get(1)
            val i = lines.indexOfFirst { kb(it, "MemTotal") != null }
            if (i >= 0) {
                val free = lines.drop(i + 1).firstNotNullOfOrNull { kb(it, "MemFree") }
                put("MYA", DuCodec.enc(kb(lines[i], "MemTotal") + (free?.let { ",$it" } ?: ""), p))
            }
        }
        runCatching {
            val st = android.os.StatFs(android.os.Environment.getDataDirectory().path)
            val gib = (1L shl 30).toDouble()
            put("H4S", DuCodec.enc("%f,%f".format(Locale.US, st.blockCountLong * st.blockSizeLong / gib, st.availableBlocksLong * st.blockSizeLong / gib), p))
        }
    }

    // libdu sub_e1ff4 (ibF): "%x%x-%ld-%ld" of statfs("/"): f_fsid[0], f_fsid[1], f_blocks, f_files
    private fun statfsId(): String = runCatching {
        val st = Os.statvfs("/")
        // bionic packs the two fsid words as val[0] | val[1] << 32
        "%x%x-%d-%d".format(st.f_fsid and 0xffffffffL, st.f_fsid ushr 32, st.f_blocks, st.f_files)
    }.getOrDefault("")

    // libdu sub_f0158 (52J), per path: "%llu:%llu" of lstat st_ino, st_dev; "0:0" when lstat fails
    private fun lstatId(path: String): String = runCatching {
        val st = Os.lstat(path)
        "${st.st_ino.toULong()}:${st.st_dev.toULong()}"
    }.getOrDefault("0:0")

    // libdu sub_16ae88 (dLH): a random UUID kept in a pref (libdu's boot_uuid, ours in du_client)
    private fun bootUuid(ctx: Context): String = ctx.getSharedPreferences("du_client", Context.MODE_PRIVATE).let { sp ->
        sp.getString("boot_uuid", null) ?: UUID.randomUUID().toString().also { sp.edit().putString("boot_uuid", it).apply() }
    }

    // mode 10 of libdu's put (sub_120fac), as foO / sfOo: the value with a char dropped, and "s" + key its checksum
    private fun JSONObject.putTwin(key: String, value: String?, p: Int) {
        if (value.isNullOrEmpty()) return
        put(key, DuCodec.enc(DuCodec.dropChar(value, p), p))
        put("s$key", DuCodec.checksum(value, p))
    }

    // lower-case MD5 of a file's bytes (generic)
    private fun fileMd5(path: String): String? = runCatching { File(path).readBytes() }.getOrNull()
        ?.let { b -> MessageDigest.getInstance("MD5").digest(b).joinToString("") { "%02x".format(it) } }

    // libdu sub_11f5fc: the file's first bytes as they are
    private fun readPrefix(path: String, n: Int): String? = runCatching {
        File(path).inputStream().use { val b = ByteArray(n); String(b, 0, maxOf(it.read(b), 0)) }
    }.getOrNull()?.takeIf { it.isNotEmpty() }

    // libdu sub_dfb80 & co: "atime.nsec,mtime.nsec" ("%ld.%ld,%ld.%ld"), only when atime is set; KyU has atime alone
    private fun statTimes(path: String, mtime: Boolean = true): String? = runCatching {
        val st = Os.stat(path)
        val (a, m) = if (Build.VERSION.SDK_INT >= 27) "${st.st_atim.tv_sec}.${st.st_atim.tv_nsec}" to "${st.st_mtim.tv_sec}.${st.st_mtim.tv_nsec}"
        else "${st.st_atime}.0" to "${st.st_mtime}.0"
        if (a.startsWith("0.")) null else if (mtime) "$a,$m" else a
    }.getOrNull()

    // libdu sub_ec934 (zvW): CANVAS_PNG as RGB_565, a radial gradient (red to blue) over it, then CANVAS_TEXT;
    // the non-zero pixel bytes (zeros skipped, at most 0xffe) MD5'd, lower case, when there are at least 8. libdu calls
    // Paint.setTextSize(int), which doesn't exist, so the text keeps the default size
    private fun canvasMd5(): String? = runCatching {
        val png = Base64.decode(CANVAS_PNG, Base64.DEFAULT)
        val bmp = BitmapFactory.decodeByteArray(png, 0, png.size).copy(Bitmap.Config.RGB_565, true)
        val (w, h) = bmp.width to bmp.height
        Canvas(bmp).apply {
            drawRect(1f, 1f, w - 1f, h - 1f, Paint().apply {
                shader = RadialGradient(w / 3f, h / 3f, w / 3f, 0xFFFF0000.toInt(), 0xFF0000FF.toInt(), Shader.TileMode.CLAMP)
            })
            drawText(CANVAS_TEXT, 1f, 10f, Paint().apply {
                color = 0xFFCCCCCC.toInt()
                style = Paint.Style.FILL_AND_STROKE
                textAlign = Paint.Align.LEFT
            })
        }
        val buf = ByteBuffer.allocate(bmp.byteCount)
        bmp.copyPixelsToBuffer(buf)
        val bytes = buf.array().filter { it != 0.toByte() }.take(0xffe).toByteArray()
        if (bytes.size < 8) null else MessageDigest.getInstance("MD5").digest(bytes).joinToString("") { "%02x".format(it) }
    }.getOrNull()

    // libdu sub_ca0f4: Settings.Global.getString
    private fun settingsGlobal(ctx: Context, key: String): String? =
        runCatching { Settings.Global.getString(ctx.contentResolver, key) }.getOrNull()

    // libdu sub_ca234: Settings.Secure, then Settings.Global
    private fun settingsString(ctx: Context, key: String): String? =
        runCatching { Settings.Secure.getString(ctx.contentResolver, key) }.getOrNull() ?: settingsGlobal(ctx, key)

    // libdu sub_cdd80 (wSK): the Wi-Fi DHCP address, dotted
    @Suppress("DEPRECATION")
    private fun dhcpIp(ctx: Context): String? = runCatching {
        val ip = (ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as android.net.wifi.WifiManager).dhcpInfo.ipAddress
        if (ip == 0) null else "${ip and 0xff}.${ip shr 8 and 0xff}.${ip shr 16 and 0xff}.${ip shr 24 and 0xff}"
    }.getOrNull()

    // libdu sub_d1284 / sub_d1574 (zpA / ozK): the active network's type and subtype names
    @Suppress("DEPRECATION")
    private fun activeNetworkInfo(ctx: Context) =
        runCatching { (ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).activeNetworkInfo }.getOrNull()

    // libdu sub_be4c8 (LkB): TelephonyManager.getDataNetworkType, when >= 0
    @SuppressLint("MissingPermission")
    private fun dataNetworkType(tm: TelephonyManager?): Int? =
        runCatching { if (Build.VERSION.SDK_INT >= 24) tm?.dataNetworkType else null }.getOrNull()?.takeIf { it >= 0 }

    // libdu sub_bd4b0 (p92): getDeviceId, else getImei
    @SuppressLint("MissingPermission", "HardwareIds")
    @Suppress("DEPRECATION")
    private fun imei(tm: TelephonyManager?): String? = runCatching { tm?.deviceId ?: if (Build.VERSION.SDK_INT >= 26) tm?.imei else null }.getOrNull()

    // libdu sub_e3e48 / sub_5672c (via factoryMac): wlan0 (or eth0) from sysfs, else from `ip link`;
    // placeholder MACs don't count
    private fun wlanMac(): String? = listOf("/sys/class/net/wlan0/address", "/sys/class/net/eth0/address")
        .firstNotNullOfOrNull { readFirstLine(it) }?.takeIf { it !in BAD_MACS } ?: ipLinkMac("wlan0")

    // libdu sub_e3f6c: `ip link`, "link/ether" of the named interface (wlan0, wlan1, p2p0)
    private fun ipLinkMac(iface: String): String? = runCatching {
        val out = Runtime.getRuntime().exec(arrayOf("ip", "link")).inputStream.bufferedReader().readLines()
        val i = out.indexOfFirst { Regex("^\\d+: $iface[:@]").containsMatchIn(it) }
        out.getOrNull(i + 1)?.let { Regex("link/ether ([0-9a-f:]{17})").find(it)?.groupValues?.get(1) }
    }.getOrNull()?.takeIf { it !in BAD_MACS }

    // libdu sub_5692c: wlan0's MAC, unless Android 9+ gives a missing or locally administered (randomised: 2nd digit
    // 2/6/a/e) one; then the factory address guessed from wlan1 / p2p0, which drivers derive from it
    private fun factoryMac(): String? {
        val w0 = wlanMac()
        fun bad(m: String?) = m == null || m.getOrElse(1) { ' ' } in "26ae"
        if (Build.VERSION.SDK_INT < 28 || !bad(w0)) return w0
        val w1 = ipLinkMac("wlan1")
        val p2p = ipLinkMac("p2p0")
        if (w1 != null && p2p != null && w1.length == p2p.length && w1.length <= 18 &&
            (w1.length < 5 || w1.substring(2, w1.length - 2) == p2p.substring(2, p2p.length - 2))
        ) return if (w1.length >= 16) w1.take(15) + p2p.drop(15) else null
        if (w1 != null && !bad(w1)) {
            val (prev, last) = w1[w1.length - 2] to w1.last()
            return w1.dropLast(2) + when (last) {
                'a', 'A' -> "${prev}9"
                '0' -> "${if (prev == '0') prev else prev - 1}f"
                else -> "$prev${last - 1}"
            }
        }
        return p2p?.replaceRange(1, 2, "2") ?: w0
    }

    // libdu sub_ced70: a network's interface name (txo), addresses (Zne), DNS servers (MCN), all as List.toString(),
    // and for the active one its HTTP proxy host (9X9, raw) and port (dki)
    private fun linkInfo(lp: android.net.LinkProperties, withProxy: Boolean, p: Int) = JSONObject().apply {
        lp.interfaceName?.let { put("txo", DuCodec.enc(it, p)) }
        if (withProxy) lp.httpProxy?.let { proxy -> proxy.host?.let { put("9X9", it) }; if (proxy.port >= 1) put("dki", proxy.port) }
        put("Zne", DuCodec.enc(lp.linkAddresses.toString(), p))
        put("MCN", DuCodec.enc(lp.dnsServers.toString(), p))
    }

    // libdu sub_cf604 (iYB): linkInfo of the active network
    private fun activeLinkInfo(ctx: Context, withProxy: Boolean, p: Int): JSONObject? = runCatching {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        cm.getLinkProperties(cm.activeNetwork)?.let { linkInfo(it, withProxy, p) }
    }.getOrNull()

    // libdu sub_cf190 (7S2): linkInfo of every network, keyed by index
    private fun allLinkInfo(ctx: Context, p: Int): JSONObject? = runCatching {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        JSONObject().apply { cm.allNetworks.forEachIndexed { i, n -> cm.getLinkProperties(n)?.let { put("$i", linkInfo(it, false, p)) } } }
    }.getOrNull()

    // libdu sub_ec2e0 (iZS): TracerPid from /proc/self/status
    private fun tracerPid(): Int? = runCatching {
        File("/proc/self/status").readLines().firstOrNull { it.startsWith("TracerPid:") }?.substringAfter(':')?.trim()?.toInt()
    }.getOrNull()

    // libdu sub_ae0d4 (yzW): enabled accessibility services' packages, each followed by ','
    private fun accessibilityServices(ctx: Context): String? = runCatching {
        val am = ctx.getSystemService(Context.ACCESSIBILITY_SERVICE) as android.view.accessibility.AccessibilityManager
        am.getEnabledAccessibilityServiceList(-1).joinToString("") { it.id.substringBefore('/') + "," }
    }.getOrNull()?.takeIf { it.isNotEmpty() }

    // libdu sub_1006f0 (Q23): user-installed CAs ("user:" aliases of AndroidCAStore) as "alias+issuer;",
    // up to 1023 chars
    private fun userCaCerts(): String? = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val sb = StringBuilder()
        for (alias in ks.aliases()) {
            if (!alias.startsWith("user:")) continue
            val issuer = (ks.getCertificate(alias) as? X509Certificate)?.issuerDN?.name.orEmpty()
            if (sb.length + alias.length + issuer.length + 2 <= 0x3ff) sb.append(alias).append('+').append(issuer).append(';')
        }
        sb.toString()
    }.getOrNull()?.takeIf { it.isNotEmpty() }


    // libdu sub_100c10 (YWu): "%s+%s;" of ip and first host per non-'#' line, capped at 511 chars
    // (ad-block hosts files are MBs).
    private fun hosts(): String = runCatching {
        val lines = listOf("/system/etc/hosts", "/etc/hosts").firstNotNullOf { runCatching { File(it).readLines() }.getOrNull() }
        val sb = StringBuilder()
        for (line in lines) {
            if (line.isEmpty() || line[0] == '#') continue
            val t = line.trim().split(Regex("\\s+"))
            if (t.size < 2) continue
            val ip = t[0].take(63)
            val host = t[1].take(255)
            if (sb.length + ip.length + host.length + 2 <= 0x1ff) sb.append(ip).append('+').append(host).append(';')
        }
        sb.toString()
    }.getOrDefault("")

    // libdu sub_dd544 / sub_dd584 (w91): /system/fonts' names in readdir order, no separator, skipping names that start
    // with '.', while the total stays under 4096 chars; then MD5 (upper, as p). Not sent when the dir can't be read.
    private fun fontsListMd5(): String? {
        val names = File("/system/fonts").list() ?: return null
        val sb = StringBuilder()
        for (name in names) {
            if (name.startsWith(".")) continue
            if (sb.length + name.length >= 0x1000) break
            sb.append(name)
        }
        return DuCodec.md5Upper(sb.toString())
    }

    // libdu sub_de144 / sub_113594 (gEd): lower-case MD5 of libreference-ril.so's bytes, else libc.so's (32-bit libs,
    // so 64-bit-only phones send neither)
    private fun systemLibMd5(): String? = listOf("/system/lib/libreference-ril.so", "/system/lib/libc.so")
        .firstNotNullOfOrNull { path -> runCatching { File(path).readBytes() }.getOrNull() }
        ?.let { bytes -> MessageDigest.getInstance("MD5").digest(bytes).joinToString("") { "%02x".format(it) } }

    // libdu sub_cf604 (iYB): the active network's capabilities
    private fun networkCaps(ctx: Context) = runCatching {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        cm.getNetworkCapabilities(cm.activeNetwork)
    }.getOrNull()

    // libdu sub_76dd0 (fxb): 100000 + local hour * 20 + rand() % 10, nudged by 1 depending on parity
    private fun timingMetric(): Int {
        val r = Random.nextInt(10)
        val base = 100000 + Calendar.getInstance().get(Calendar.HOUR_OF_DAY) * 20 + r
        return if (r % 2 == 0) base - 1 else base + 1
    }

    // libdu sub_a6158 (QVn): one bit per granted permission, in this order
    private fun permissionMask(ctx: Context): Int {
        val pm = ctx.packageManager
        val pkg = ctx.packageName
        val perms = listOf(
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.READ_PHONE_STATE",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.READ_EXTERNAL_STORAGE"
        )
        var mask = 0
        for (i in perms.indices) {
            if (pm.checkPermission(perms[i], pkg) == PackageManager.PERMISSION_GRANTED) mask = mask or (1 shl i)
        }
        return mask
    }

    // libdu sub_d1848 (J7w): mobile data switched on
    private fun mobileDataEnabled(ctx: Context, tm: TelephonyManager?): Int {
        return runCatching {
            if (Build.VERSION.SDK_INT >= 26) {
                if (tm?.isDataEnabled == true) 1 else 0
            } else {
                val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                if (cm?.javaClass?.getMethod("getMobileDataEnabled")?.invoke(cm) == true) 1 else 0
            }
        }.getOrDefault(0)
    }

    // libdu sub_f52ac (wlM): the sticky USB_STATE broadcast, 2 = connected, 1 = adb
    private fun usbState(ctx: Context): Int {
        return runCatching {
            val usb = ctx.registerReceiver(null, IntentFilter("android.hardware.usb.action.USB_STATE"))
            var state = 0
            if (usb?.getBooleanExtra("connected", false) == true) state = state or 2
            if (usb?.getBooleanExtra("adb", false) == true) state = state or 1
            state
        }.getOrDefault(0)
    }

    // libdu's "is it installed": getApplicationIcon doesn't throw NameNotFoundException
    private fun installed(pm: PackageManager, pkg: String) = runCatching { pm.getApplicationIcon(pkg) }.isSuccess

    // libdu sub_102638 (sir / 0R1 / Z5q / y3z): one digit per package, '1' installed; all-zero collapses to "0"
    private fun packageDigits(ctx: Context, pkgs: List<String>): String {
        val d = pkgs.joinToString("") { if (installed(ctx.packageManager, it)) "1" else "0" }
        return if ('1' in d) d else "0"
    }

    // libdu sub_1057e4 (xHX): 35 digits = FRAMEWORK_FILES[0..27], /proc/mounts names magisk, the APK size seen by
    // java.io.File differs from stat() (file access redirected), FRAMEWORK_FILES[28..32]; '1' yes, '0' no, '2' unknown.
    // All '0' collapses to "0".
    private fun checkFrameworks(ctx: Context): String {
        fun file(p: String) = try {
            if (Os.access(p, OsConstants.F_OK)) "1" else "2"
        } catch (e: ErrnoException) {
            if (e.errno == OsConstants.ENOENT || e.errno == OsConstants.ENOTDIR) "0" else "2"
        }
        val mounts = runCatching { if ("magisk" in File("/proc/mounts").readText()) "1" else "0" }.getOrDefault("2")
        val apk = runCatching {
            val p = ctx.applicationInfo.publicSourceDir
            if (File(p).length() != Os.stat(p).st_size) "1" else "0"
        }.getOrDefault("2")
        val files = FRAMEWORK_FILES.map(::file)
        val d = (files.take(28) + mounts + apk + files.drop(28)).joinToString("")
        return if (d.all { it == '0' }) "0" else d
    }

    // libdu sub_1021fc (Xl9): /proc/self/maps names "sandyz" / "virtualcam", some app's Android/data/<pkg>/cache holds
    // stream.txt / virtual.mp4; one digit each
    private fun checkVirtualCamera(): String {
        val maps = runCatching { File("/proc/self/maps").readText() }.getOrDefault("")
        val apps = File("/storage/emulated/0/Android/data").list().orEmpty()
        fun anyCache(name: String) = apps.any { File("/storage/emulated/0/Android/data/$it/cache/$name").exists() }
        return listOf("sandyz" in maps, "virtualcam" in maps, anyCache("stream.txt"), anyCache("virtual.mp4"))
            .joinToString("") { if (it) "1" else "0" }
    }

    // libdu sub_101f68 (Chh): 1 when DCIM/Camera1 holds a VCAM_FILES file or some app has files/Camera1/virtual.mp4
    private fun checkCameraFolder(): Int {
        val dcim = listOf("/storage/emulated/0/DCIM/Camera1", "/sdcard/DCIM/Camera1").any { d -> VCAM_FILES.any { File("$d/$it").exists() } }
        val apps = File("/storage/emulated/0/Android/data").list().orEmpty()
            .any { File("/storage/emulated/0/Android/data/$it/files/Camera1/virtual.mp4").exists() }
        return if (dcim || apps) 1 else 0
    }

    // libdu sub_adcd4 (qH9): "1" when the parent of our data dir can be listed (only outside the normal app sandbox)
    private fun checkDataDir(ctx: Context): String {
        return runCatching {
            val parent = File(ctx.applicationInfo.dataDir).parentFile
            if (parent?.canRead() == true && !parent.listFiles().isNullOrEmpty()) "1" else "0"
        }.getOrDefault("0")
    }

    // libdu sub_e5cc0 (QgA): a SU_PATHS path exists, or `which su` names one
    private fun checkSu(): Int {
        if (SU_PATHS.any { File(it).exists() }) return 1
        val which = runCatching { Runtime.getRuntime().exec(arrayOf("which", "su")).inputStream.bufferedReader().readLine() }.getOrNull()
        return if (!which.isNullOrBlank() && File(which.trim()).exists()) 1 else 0
    }

    // libdu sub_101738 (5mZ): SSL_METHODS bits set for methods that are native (hooked)
    private fun checkSslHook(): Int {
        var mask = 0
        for ((i, pair) in SSL_METHODS.withIndex()) {
            runCatching {
                val cls = Class.forName(pair.first)
                if (cls.declaredMethods.any { it.name == pair.second && Modifier.isNative(it.modifiers) }) {
                    mask = mask or (1 shl i)
                }
            }
        }
        return mask
    }

    // libdu sub_101a00 (0KQ): 1 when the default trust manager accepts an empty chain (a TLS bypass is installed)
    private fun checkTrustManager(): Int {
        return runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            for (tm in tmf.trustManagers) {
                if (tm is X509TrustManager) {
                    try {
                        tm.checkServerTrusted(emptyArray<X509Certificate>(), "RSA")
                        return 1
                    } catch (_: Throwable) {
                    }
                }
            }
            0
        }.getOrDefault(0)
    }

    // libdu sub_10251c (D32): CAMERA_METHODS bits set for methods that are native (hooked)
    private fun checkCameraHook(): Int {
        var mask = 0
        for ((cls, name, bit) in CAMERA_METHODS) {
            runCatching {
                if (Class.forName(cls).declaredMethods.any { it.name == name && Modifier.isNative(it.modifiers) }) {
                    mask = mask or bit
                }
            }
        }
        return mask
    }

    // libdu sub_100f48 (bzt): getDeviceId / getImei / getMeid / getSubscriberId turned native (hooked), one digit each
    private fun checkTelephonyHook(): String = runCatching {
        val methods = Class.forName("android.telephony.TelephonyManager").declaredMethods
        val d0 = if (methods.any { it.name == "getDeviceId" && Modifier.isNative(it.modifiers) }) 1 else 0
        val d1 = if (methods.any { it.name == "getImei" && Modifier.isNative(it.modifiers) }) 1 else 0
        val d2 = if (methods.any { it.name == "getMeid" && Modifier.isNative(it.modifiers) }) 1 else 0
        val d3 = if (methods.any { it.name == "getSubscriberId" && Modifier.isNative(it.modifiers) }) 1 else 0
        "%d%d%d%d".format(d0, d1, d2, d3)
    }.getOrDefault("0000")

    // the file's first line, trimmed; null when empty or unreadable (generic)
    private fun readFirstLine(path: String): String? =
        runCatching { File(path).bufferedReader().use { it.readLine() }?.trim()?.takeIf { it.isNotEmpty() } }.getOrNull()

    // android.os.SystemProperties.get (libdu reads properties inline, no single sub)
    @SuppressLint("PrivateApi")
    private fun prop(key: String, def: String): String = runCatching {
        Class.forName("android.os.SystemProperties").getMethod("get", String::class.java, String::class.java)
            .invoke(null, key, def) as String
    }.getOrDefault(def)
}

// The libdu transforms.
internal object DuCodec {

    private val KEY = "xp7j@&!v5]2k#+3z{n9\$q^r%[8f1*d4e:c>0l?m/6)yb-=w}".toByteArray()

    // Request/response stream cipher: repeating XOR with key-table entry 16.
    fun xor(data: ByteArray): ByteArray = ByteArray(data.size) { (data[it].toInt() xor KEY[it % KEY.size].toInt()).toByte() }

    // libdu sub_184594: the encoding parameter, atoi of the time string's last 3 chars with '.' dropped
    fun param(time: String): Int = time.takeLast(3).replace(".", "").toIntOrNull() ?: 0

    // The four shuffles, picked by (p / 100) % 4; the first is sub_110898.
    fun shuffle(s: String, p: Int): String {
        val n = s.length
        val m = n / 2
        return buildString(n) {
            when (p / 100 % 4) {
                0 -> { if (n % 2 == 1) append(s[m]); for (i in 0 until m) append(s[n - 1 - i]).append(s[m - 1 - i]) }
                1 -> { for (i in 0 until m) append(s[n - 1 - i]).append(s[i]); if (n % 2 == 1) append(s[m]) }
                2 -> { for (i in n - 1 downTo 0 step 2) append(s[i]); for (i in n - 2 downTo 0 step 2) append(s[i]) }
                else -> { for (i in 0 until n step 2) append(s[i]); for (i in 1 until n step 2) append(s[i]) }
            }
        }
    }

    // Field value obfuscation: every char rotated by p % 100 % 57 + 1 within printable ASCII, then shuffled.
    // shortcut: chars outside 0x20..0x7e are left as they are (never seen in a field), check libdu if one turns up
    fun enc(s: String, p: Int): String {
        val k = p % 100 % 57 + 1
        return shuffle(s.map { if (it.code in 0x20..0x7e) ((it.code - 0x20 + k) % 95 + 0x20).toChar() else it }.joinToString(""), p)
    }

    // libdu sub_120bec: drops the char at n-1-p%10 when n > 9, else the last one.
    fun dropChar(s: String, p: Int): String {
        if (s.length <= 1) return s
        val i = if (s.length > 9) s.length - 1 - p % 10 else s.length - 1
        return s.removeRange(i, i + 1)
    }

    // Companion of dropChar, stored under "s" + key: MD5(str(sum of chars + p%100/10))[:7]; "CFCD208" for 1-char input.
    fun checksum(s: String, p: Int): String =
        if (s.length <= 1) "CFCD208" else md5Upper((s.sumOf { it.code } + p % 100 / 10).toString()).take(7)

    // P1J/AYk: SHA1(android_id) upper, sliced [1:7]:[13:19]:[7:13].
    fun fakeMac(sha1Upper: String): String =
        "${sha1Upper.substring(1, 7)}:${sha1Upper.substring(13, 19)}:${sha1Upper.substring(7, 13)}"

    fun md5Upper(s: String): String = hashHexUpper("MD5", s)

    fun hashHexUpper(alg: String, s: String): String =
        MessageDigest.getInstance(alg).digest(s.toByteArray()).joinToString("") { "%02X".format(it) }
}
