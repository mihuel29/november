package org.novembervault.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w393dp-h873dp-night-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AppearanceTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun firstLaunchOnDarkScreen() {
        ui.onNodeWithText("Ler QR Code").assertIsDisplayed().assertIsEnabled()
        assertReadable("Parear com a Web", "first-launch")
    }

    @Test @Config(qualifiers = "w320dp-h568dp-notnight-xhdpi")
    fun compactLightSystemAllowsManualAddressAndScroll() {
        assertReadable("Parear com a Web", "compact")
        val button = ui.onNodeWithText("Ler QR Code").fetchSemanticsNode()
        assertTrue(button.boundsInWindow.height >= button.size.height - 1f)
        ui.onNodeWithText("Editar endereço do servidor").performScrollTo().performClick()
        ui.onNode(hasSetTextAction()).performScrollTo().performTextInput("https://192.168.1.10")
        ui.onNodeWithText("Ler QR Code").performScrollTo().assertIsDisplayed()
        ui.onNodeWithText("Usar endereço do QR").performScrollTo().performClick()
        ui.onNode(hasSetTextAction()).assertDoesNotExist()
    }

    private fun show(content: @Composable () -> Unit) {
        ui.runOnIdle { ui.activity.setContent { NovemberTheme { content() } } }
        ui.waitForIdle()
    }

    @Test fun unlockRequiresPatternAndPin() {
        show { Gate(true, false, false, "", { _, _ -> }, {}, { _, _, _ -> }) }
        assertReadable("Abra seu cofre", "unlock")
        ui.onNodeWithText("Destrancar").assertIsNotEnabled()
        for (i in 1..4) ui.onNodeWithContentDescription("Ponto $i").performClick()
        ui.onNode(hasSetTextAction()).performTextInput("125689")
        ui.onNodeWithText("Destrancar").assertIsEnabled()
        ui.onNodeWithText("Refazer").performClick()
        ui.onNodeWithText("Destrancar").assertIsNotEnabled()
    }

    @Test fun setupRejectsMatchingPanicPin() {
        show { Gate(false, true, false, "", { _, _ -> }, {}, { _, _, _ -> }) }
        for (i in 1..4) ui.onNodeWithContentDescription("Ponto $i").performClick()
        val fields = ui.onAllNodes(hasSetTextAction())
        fields.assertCountEquals(4)
        for (i in 0..3) fields[i].performScrollTo().performTextInput("123456")
        ui.onNodeWithText("Proteger e sincronizar").performScrollTo().assertIsNotEnabled()
        for (i in 2..3) fields[i].performScrollTo().performTextReplacement("654321")
        ui.onNodeWithText("Proteger e sincronizar").performScrollTo().assertIsDisplayed().assertIsEnabled()
    }

    @Test fun setupEmptyVaultDisplaysWarning() {
        show { Gate(false, true, false, "", { _, _ -> }, {}, { _, _, _ -> }, emptyVault = true) }
        ui.onNodeWithText("Cofre vazio", substring = true).assertIsDisplayed()
    }

    @Test fun preferencesAndConfirmation() {
        show { Preferences("https://192.168.1.10", "dev_teste", 15, {}, {}, {}, {}) }
        assertReadable("Preferências", "settings")
        ui.onNodeWithText("Revogar e desparear").performScrollTo().performClick()
        ui.onNodeWithText("Desparear aparelho?").assertIsDisplayed()
        ui.onNodeWithText("Cancelar").performClick()
        ui.onNodeWithText("Desparear aparelho?").assertDoesNotExist()
    }

    @Test fun foldersCanBeOpenedDuringSyncWithoutEnablingMutations() {
        val pair = Pairing("https://192.168.1.10", "dev_teste", ByteArray(64), ByteArray(32))
        val api = VaultApi(pair).also { it.close() }
        val media = VaultMedia(ui.activity, ui.activity.noBackupFilesDir, api, pair.mk)
        val items = listOf(Item("a", "root", "Viagens", true), Item("b", "a", "Fotos", true)).associateBy { it.id }
        try {
            show {
                var folder by remember { mutableStateOf("root") }
                var trash by remember { mutableStateOf(false) }
                Gallery(items, media, true, folder, trash, { folder = it }, { trash = it },
                    { _, _ -> }, {}, { _, _ -> }, {}, {}, {}, {}, {})
            }
            assertReadable("Viagens", "gallery")
            ui.onNodeWithText("Nova pasta").assertIsNotEnabled()
            ui.onNodeWithText("Viagens").performClick()
            ui.onNodeWithText("Fotos").assertIsDisplayed()
            ui.onNodeWithContentDescription("Voltar").performClick()
            ui.onNodeWithText("Fotos").assertDoesNotExist()
        } finally { media.close() }
    }

    @Test fun importButtonOffersGalleryAndFilePicker() {
        val pair = Pairing("https://192.168.1.10", "dev_teste", ByteArray(64), ByteArray(32))
        val api = VaultApi(pair).also { it.close() }
        val media = VaultMedia(ui.activity, ui.activity.noBackupFilesDir, api, pair.mk)
        val calls = mutableListOf<Pair<String, ImportSource>>()
        try {
            show {
                Gallery(emptyMap(), media, false, "root", false, {}, {},
                    { _, _ -> }, {}, { parent, source -> calls.add(parent to source) }, {}, {}, {}, {}, {})
            }
            ui.onNodeWithText(" Importar").performClick()
            ui.onNodeWithText("Fotos e vídeos (Galeria)").assertIsDisplayed().performClick()
            ui.onNodeWithText(" Importar").performClick()
            ui.onNodeWithText("Outros arquivos").assertIsDisplayed().performClick()
            assertEquals(listOf("root" to ImportSource.MEDIA, "root" to ImportSource.FILES), calls)
        } finally { media.close() }
    }

    private fun assertReadable(label: String, report: String) {
        val title = ui.onNodeWithText(label, useUnmergedTree = true).assertIsDisplayed().fetchSemanticsNode().boundsInWindow
        ui.runOnIdle {
            val window = ui.activity.window
            assertTrue(window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            // Draw only the test activity with synthetic data, never a real device window.
            val view = window.decorView
            val image = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(image))
            File("build/reports/$report.png").apply {
                parentFile?.mkdirs()
                outputStream().use { image.compress(Bitmap.CompressFormat.PNG, 100, it) }
            }
            var light = 0
            var dark = 0
            for (y in title.top.toInt() until title.bottom.toInt()) {
                for (x in title.left.toInt() until title.right.toInt()) {
                    val l = Color(image.getPixel(x,y)).luminance()
                    if (l > 0.65f) light++ else if (l < 0.09f) dark++
                }
            }
            assertTrue("Expected bright text on dark background: $light / $dark", light > 150 && dark > light)
        }
    }
}
