package com.example.scammerapp.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View
import android.view.animation.PathInterpolator

/**
 * Circular risk gauge: a 270 degree track with an animated progress arc.
 * The score text is drawn by the layout on top of this view.
 */
class RiskGaugeView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val progressPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcBounds = RectF()
    private var animator: ValueAnimator? = null
    private var displayed = 0f

    var score: Int = 0
        set(value) {
            field = value.coerceIn(0, 100)
            animateTo(field.toFloat())
        }

    var progressColor: Int = Color.WHITE
        set(value) {
            field = value
            progressPaint.color = value
            invalidate()
        }

    var trackColor: Int = 0x33FFFFFF
        set(value) {
            field = value
            trackPaint.color = value
            invalidate()
        }

    var strokeWidth: Float = dp(12f)
        set(value) {
            field = value
            requestLayout()
            invalidate()
        }

    init {
        trackPaint.color = trackColor
        progressPaint.color = progressColor
    }

    private fun animateTo(target: Float) {
        animator?.cancel()
        animator = ValueAnimator.ofFloat(displayed, target).apply {
            duration = 650
            interpolator = PathInterpolator(0.2f, 0f, 0f, 1f)
            addUpdateListener {
                displayed = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        val inset = strokeWidth / 2f + paddingLeft
        val size = minOf(width, height).toFloat()
        val left = (width - size) / 2f + inset
        val top = (height - size) / 2f + inset
        val right = left + size - inset * 2
        val bottom = top + size - inset * 2
        arcBounds.set(left, top, right, bottom)

        trackPaint.strokeWidth = strokeWidth
        progressPaint.strokeWidth = strokeWidth

        canvas.drawArc(arcBounds, START_ANGLE, SWEEP_ANGLE, false, trackPaint)

        val sweep = SWEEP_ANGLE * (displayed / 100f)
        if (sweep > 0.5f) {
            canvas.drawArc(arcBounds, START_ANGLE, sweep, false, progressPaint)
        }
    }

    private fun dp(value: Float): Float = value * resources.displayMetrics.density

    private companion object {
        const val START_ANGLE = 135f
        const val SWEEP_ANGLE = 270f
    }
}
