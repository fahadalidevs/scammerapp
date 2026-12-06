package com.example.scammerapp

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import com.example.scammerapp.analysis.CodeFormat
import com.example.scammerapp.result.ResultActivity
import com.example.scammerapp.scanner.ScanActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowActivity

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ScannerFlowTest {

    @Test
    fun `home screen inflates with the scan entry points`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        assertNotNull(activity.findViewById<View>(R.id.scanButton))
        assertNotNull(activity.findViewById<View>(R.id.checkButton))
        assertNotNull(activity.findViewById<View>(R.id.urlInput))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.emptyHistory).visibility)
    }

    @Test
    fun `checking a suspicious link opens the result screen`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        activity.findViewById<EditText>(R.id.urlInput).setText("https://paypal.com.secure-login.tk/verify")
        activity.findViewById<View>(R.id.checkButton).performClick()

        val started: ShadowActivity.IntentForResult = shadowOf(activity).nextStartedActivityForResult
        assertNotNull(started)
        assertEquals(ResultActivity::class.java.name, started.intent.component?.className)
    }

    @Test
    fun `a scanned code is listed in the history`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        activity.findViewById<EditText>(R.id.urlInput).setText("https://bit.ly/3xYzAbC")
        activity.findViewById<View>(R.id.checkButton).performClick()

        val historyContainer = activity.findViewById<android.widget.LinearLayout>(R.id.historyContainer)
        assertEquals(1, historyContainer.childCount)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.emptyHistory).visibility)
    }

    @Test
    fun `a scanned barcode is listed in the history with its symbology`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        shadowOf(RuntimeEnvironment.getApplication())
            .grantPermissions(Manifest.permission.CAMERA)
        activity.findViewById<View>(R.id.scanButton).performClick()

        val request = shadowOf(activity).nextStartedActivityForResult?.intent
        assertNotNull(request)

        val result = Intent()
            .putExtra(ScanActivity.EXTRA_PAYLOAD, "5901234123457")
            .putExtra(ScanActivity.EXTRA_FORMAT, CodeFormat.EAN_13.name)
        shadowOf(activity).receiveResult(request, Activity.RESULT_OK, result)

        val historyContainer = activity.findViewById<LinearLayout>(R.id.historyContainer)
        assertEquals(1, historyContainer.childCount)

        val row = historyContainer.getChildAt(0)
        assertEquals("EAN-13", row.findViewById<TextView>(R.id.historyFormat).text.toString())
    }
}
