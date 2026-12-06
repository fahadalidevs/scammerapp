package com.example.scammerapp

import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import com.example.scammerapp.analysis.CodeFormat
import com.example.scammerapp.result.ResultActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ResultActivityTest {

    @Test
    fun `a scam link is shown as high risk with reasons`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://paypal.com.secure-login.tk/verify"
        )
        val controller = Robolectric.buildActivity(ResultActivity::class.java, intent).setup()
        val activity = controller.get()

        assertEquals("High risk", activity.findViewById<TextView>(R.id.severityText).text.toString())
        assertTrue(activity.findViewById<LinearLayout>(R.id.findingsContainer).childCount > 0)
        assertEquals(
            "paypal.com.secure-login.tk",
            activity.findViewById<TextView>(R.id.hostText).text.toString()
        )
    }

    @Test
    fun `a clean link is shown as safe without findings`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://www.amazon.com/gp/product/B01"
        )
        val controller = Robolectric.buildActivity(ResultActivity::class.java, intent).setup()
        val activity = controller.get()

        assertEquals("Looks safe", activity.findViewById<TextView>(R.id.severityText).text.toString())
        assertEquals(0, activity.findViewById<LinearLayout>(R.id.findingsContainer).childCount)
    }

    @Test
    fun `a scanned barcode shows the symbology it was read from`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "5901234123457",
            CodeFormat.EAN_13
        )
        val controller = Robolectric.buildActivity(ResultActivity::class.java, intent).setup()
        val activity = controller.get()

        assertEquals("EAN-13", activity.findViewById<TextView>(R.id.formatChip).text.toString())
        assertEquals("Looks safe", activity.findViewById<TextView>(R.id.severityText).text.toString())
    }

    @Test
    fun `a typed payload has no symbology chip`() {
        val intent = ResultActivity.createIntent(
            RuntimeEnvironment.getApplication(),
            "https://www.amazon.com/gp/product/B01"
        )
        val controller = Robolectric.buildActivity(ResultActivity::class.java, intent).setup()
        val activity = controller.get()

        assertEquals(View.GONE, activity.findViewById<TextView>(R.id.formatChip).visibility)
    }
}
