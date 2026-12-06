package com.example.scammerapp

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import com.example.scammerapp.analysis.CodeFormat
import com.example.scammerapp.result.ResultActivity
import com.example.scammerapp.scanner.ScanActivity
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.io.FileOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ScreenshotTest {

    private fun capture(view: View, name: String, background: String = "#F4F6FC", height: Int = 2200) {
        val width = 1080
        view.measure(
            View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY)
        )
        view.layout(0, 0, width, height)

        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(Color.parseColor(background))
        view.draw(canvas)

        val dir = File("build/screenshots")
        dir.mkdirs()
        FileOutputStream(File(dir, "$name.png")).use {
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `capture home`() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        capture(activity.window.decorView, "home")
    }

    @Test
    fun `capture result high risk`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://paypal.com.secure-login.tk/verify"
        )
        val activity = Robolectric.buildActivity(ResultActivity::class.java, intent).setup().get()
        capture(activity.window.decorView, "result_high")
    }

    @Test
    fun `capture result safe`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://www.amazon.com/gp/product/B01"
        )
        val activity = Robolectric.buildActivity(ResultActivity::class.java, intent).setup().get()
        capture(activity.window.decorView, "result_safe")
    }

    @Test
    fun `capture result barcode`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "5901234123457",
            CodeFormat.EAN_13
        )
        val activity = Robolectric.buildActivity(ResultActivity::class.java, intent).setup().get()
        capture(activity.window.decorView, "result_barcode")
    }

    @Test
    fun `capture home with history`() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()

        shadowOf(RuntimeEnvironment.getApplication()).grantPermissions(Manifest.permission.CAMERA)
        scan(activity, "5901234123457", CodeFormat.EAN_13)
        scan(activity, "https://bit.ly/3xYzAbC", CodeFormat.QR_CODE)

        capture(activity.window.decorView, "home_history", height = 3200)
    }

    private fun scan(activity: MainActivity, payload: String, format: CodeFormat) {
        activity.findViewById<View>(R.id.scanButton).performClick()
        val request = shadowOf(activity).nextStartedActivityForResult?.intent
        shadowOf(activity).receiveResult(
            request,
            Activity.RESULT_OK,
            Intent()
                .putExtra(ScanActivity.EXTRA_PAYLOAD, payload)
                .putExtra(ScanActivity.EXTRA_FORMAT, format.name)
        )
    }

    @Test
    @Config(qualifiers = "w411dp-h891dp-night-xxhdpi")
    fun `capture home in dark mode`() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        capture(activity.window.decorView, "home_dark", "#161B24")
    }

    @Test
    @Config(qualifiers = "w411dp-h891dp-night-xxhdpi")
    fun `capture result in dark mode`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://paypal.com.secure-login.tk/verify"
        )
        val activity = Robolectric.buildActivity(ResultActivity::class.java, intent).setup().get()
        capture(activity.window.decorView, "result_dark", "#161B24")
    }
}
