package com.example.scammerapp.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator

/**
 * Draws the framing guide over the camera preview: everything outside the
 * scan window is dimmed, the corners are bracketed, and a line sweeps
 * through the window to show the app is looking for a code.
 */
class ScanOverlayView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private val scrimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = 0xA6000000.toInt()
    }
    private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        color = Color.WHITE
        strokeWidth = dp(4f)
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = dp(2f)
        color = 0xFF5C9BFF.toInt()
    }
    private val scrimPath = Path()
    private var sweep = 0f
    private var animator: ValueAnimator? = null

    var frameSize: Float = dp(280f)
        set(value) {
            field = value
            invalidate()
        }

    var lineColor: Int = 0xFF5C9BFF.toInt()
        set(value) {
            field = value
            linePaint.color = value
            invalidate()
        }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startSweep()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        super.onDetachedFromWindow()
    }

    private fun startSweep() {
        if (animator != null) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 2000
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = LinearInterpolator()
            addUpdateListener {
                sweep = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    override fun onDraw(canvas: Canvas) {
        val centerX = width / 2f
        val centerY = height / 2f
        val half = frameSize / 2f
        val left = centerX - half
        val top = centerY - half
        val right = centerX + half
        val bottom = centerY + half

        scrimPath.reset()
        scrimPath.fillType = Path.FillType.EVEN_ODD
        scrimPath.addRect(0f, 0f, width.toFloat(), height.toFloat(), Path.Direction.CW)
        scrimPath.addRect(left, top, right, bottom, Path.Direction.CW)
        canvas.drawPath(scrimPath, scrimPaint)

        val corner = dp(38f)
        canvas.drawLine(left, top, left + corner, top, bracketPaint)
        canvas.drawLine(left, top, left, top + corner, bracketPaint)
        canvas.drawLine(right, top, right - corner, top, bracketPaint)
        canvas.drawLine(right, top, right, top + corner, bracketPaint)
        canvas.drawLine(left, bottom, left + corner, bottom, bracketPaint)
        canvas.drawLine(left, bottom, left, bottom - corner, bracketPaint)
        canvas.drawLine(right, bottom, right - corner, bottom, bracketPaint)
        canvas.drawLine(right, bottom, right, bottom - corner, bracketPaint)

        val lineY = top + frameSize * (0.08f + 0.84f * sweep)
        linePaint.shader = LinearGradient(
            left,
            lineY,
            right,
            lineY,
            intArrayOf(Color.TRANSPARENT, lineColor, Color.TRANSPARENT),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawLine(left + corner * 0.6f, lineY, right - corner * 0.6f, lineY, linePaint)
    }

    private fun dp(value: Float): Float = value * resources.displayMetrics.density
}
