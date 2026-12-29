package com.nielcode.kupass.ui.components

import android.view.View
import android.view.ViewGroup
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.core.view.children

/**
 * Mochi's buttons keep their label on a child node. Merging gives TalkBack and tests one button
 * node with its label and enabled state.
 */
internal fun Modifier.mergeButtonLabel(): Modifier = semantics(mergeDescendants = true) {}

// shortcut: private class name, update the match and R8 rule after a Mochi rename.
private const val MOCHI_OVERLAY_CLASS = "ui.feice.mochi.overlay.OverlayHost"

/**
 * True while a Mochi dialog, menu, popover, or sheet is visible in this decor view. Mochi draws
 * them as views added to the decor view instead of in their own window, so TalkBack can still
 * reach, and press, the page behind them; the app hides the page's semantics while this is true, as
 * a dialog window would. MochiToast uses the same overlay but is not modal: Kupass shows platform
 * toasts instead.
 */
internal fun ViewGroup.mochiOverlayOpen(): State<Boolean> {
    val open = mutableStateOf(hasVisibleMochiOverlay())
    // Mochi can keep the host attached and change its visibility between overlays.
    viewTreeObserver.addOnGlobalLayoutListener { open.value = hasVisibleMochiOverlay() }
    return open
}

private fun ViewGroup.hasVisibleMochiOverlay(): Boolean = children.any {
    it.visibility == View.VISIBLE && it.javaClass.name == MOCHI_OVERLAY_CLASS
}
