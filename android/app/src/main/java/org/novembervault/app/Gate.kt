package org.novembervault.app

import android.Manifest
import android.content.pm.PackageManager
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeView
import com.journeyapps.barcodescanner.CameraPreview
import com.journeyapps.barcodescanner.DefaultDecoderFactory

@Composable
private fun Scanner(read: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val current by rememberUpdatedState(read)
    var unavailable by remember { mutableStateOf(false) }
    val view = remember { BarcodeView(context).apply {
        decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        isSaveEnabled = false
        addStateListener(object : CameraPreview.StateListener {
            override fun previewSized() = Unit
            override fun previewStarted() { unavailable = false }
            override fun previewStopped() = Unit
            override fun cameraClosed() = Unit
            override fun cameraError(error: Exception) { unavailable = true }
        })
    } }
    if (unavailable) {
        Text("Não foi possível abrir a câmera. Feche outros apps que usam a câmera e tente novamente.", color=palette.error)
        return
    }
    AndroidView({ view }, Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(16.dp)))
    DisposableEffect(lifecycle,view) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    view.resume()
                    view.decodeSingle { result ->
                        if (lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) current(result.text)
                    }
                }
                Lifecycle.Event.ON_PAUSE -> { view.stopDecoding(); view.pause() }
                else -> Unit
            }
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer); view.stopDecoding(); view.pause() }
    }
}

@Composable private fun ScanGlyph(modifier: Modifier) {
    val ink = LocalContentColor.current
    Canvas(modifier) {
        val unit = size.minDimension / 24
        fun point(x: Int, y: Int) = Offset(x * unit, y * unit)
        fun line(x: Int, y: Int, endX: Int, endY: Int) =
            drawLine(ink,point(x,y),point(endX,endY),2*unit,StrokeCap.Round)
        for (x in listOf(2,22)) for (y in listOf(2,22)) {
            line(x,y,if (x==2) 7 else 17,y)
            line(x,y,x,if (y==2) 7 else 17)
        }
        for ((x,y) in listOf(6 to 6,14 to 6,6 to 14)) {
            drawRoundRect(ink, point(x,y),Size(4*unit,4*unit),CornerRadius(.6f*unit),style=Stroke(1.8f*unit))
        }
        line(14,14,16,14); line(18,16,18,18); line(14,17,14,18)
    }
}

@Composable private fun Step(n: Int, text: String) {
    Row(verticalAlignment=Alignment.CenterVertically, horizontalArrangement=Arrangement.spacedBy(12.dp)) {
        Surface(shape=CircleShape, color=palette.primaryContainer, contentColor=palette.onPrimaryContainer) {
            Box(Modifier.size(32.dp), contentAlignment=Alignment.Center) { Text(n.toString(),fontWeight=FontWeight.Bold) }
        }
        Text(text, Modifier.weight(1f), style=MaterialTheme.typography.bodyLarge)
    }
}

@Composable
fun Gate(paired: Boolean, setup: Boolean, busy: Boolean, error: String,
         scan: (String,String?) -> Unit, reset: () -> Unit, authenticate: (String,String,String) -> Unit,
         emptyVault: Boolean = false) {
    var scanning by remember { mutableStateOf(false) }
    var denied by remember { mutableStateOf(false) }
    var custom by remember { mutableStateOf(false) }
    var lan by remember { mutableStateOf("") }
    val context = LocalContext.current
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        scanning = ok; denied = !ok
    }
    val intro = !paired && !setup && !scanning && !busy
    val scroll = rememberScrollState()
    LaunchedEffect(scanning,setup,busy,error) { scroll.scrollTo(0) }
    BoxWithConstraints(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(Color(0xFF102C2C),palette.background,palette.background))),contentAlignment=Alignment.Center) {
        val compact = maxHeight < 720.dp || maxWidth < 350.dp || LocalDensity.current.fontScale > 1.15f
        Column(Modifier.widthIn(max=470.dp).fillMaxWidth().verticalScroll(scroll)
            .padding(horizontal=if (compact) 16.dp else 22.dp, vertical=if (compact) 16.dp else 24.dp),
            verticalArrangement=Arrangement.spacedBy(if (compact) 10.dp else 16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(9.dp)) {
                Image(painterResource(R.drawable.shield), null, Modifier.size(34.dp).clip(RoundedCornerShape(10.dp)))
                Text("November", style = MaterialTheme.typography.titleLarge,fontWeight=FontWeight.Bold)
            }
            if (intro && !compact) {
                Spacer(Modifier.height(8.dp))
                Surface(shape=RoundedCornerShape(22.dp),color=palette.primaryContainer,
                    border=BorderStroke(1.dp,Color(0xFF306257)),contentColor=palette.primary) {
                    ScanGlyph(Modifier.padding(16.dp).size(40.dp))
                }
            }
            Text(when {busy -> "Verificando…"; setup -> "Proteja este aparelho"; paired -> "Abra seu cofre"; scanning -> "Ler QR Code"; else -> "Parear com a Web"},
                style=MaterialTheme.typography.headlineMedium, fontWeight=FontWeight.Bold, letterSpacing=(-0.7).sp)
            if (error.isNotEmpty()) Surface(shape=RoundedCornerShape(14.dp),color=palette.errorContainer,contentColor=palette.onErrorContainer) {
                Text(error,Modifier.fillMaxWidth().padding(16.dp))
            }
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            } else if (paired || setup) {
                if (setup) BackHandler { reset() }
                if (setup && emptyVault) Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = palette.surfaceVariant,
                    border = BorderStroke(1.dp, palette.outlineVariant)
                ) {
                    Text(
                        "Cofre vazio: ainda não há eventos para validar a chave mestra. Confirme que o QR foi gerado na sua sessão Web antes de continuar.",
                        Modifier.fillMaxWidth().padding(14.dp),
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Credentials(setup,authenticate)
                if (setup) TextButton(onClick=reset) { Text("Cancelar pareamento") }
            } else if (scanning) {
                BackHandler { scanning = false }
                Text("Enquadre o QR gerado pelo seu cofre.")
                Scanner { raw -> scanning = false; scan(raw,if(custom) lan.trim().ifBlank { null } else null) }
                TextButton(onClick={ scanning = false }) { Text("Cancelar") }
            } else {
                Text("Conecte o celular ao Wi-Fi do servidor para abrir seu cofre neste aparelho.",color=palette.onSurfaceVariant)
                Surface(Modifier.fillMaxWidth(), shape=RoundedCornerShape(20.dp),color=palette.surface,
                    border=BorderStroke(1.dp,palette.outlineVariant)) {
                    Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(16.dp)) {
                        Step(1,"No computador, abra o cofre e escolha Parear Android.")
                        Step(2,"Gere o código e leia com a câmera antes de expirar.")
                    }
                }
                Button(onClick={
                    if (ContextCompat.checkSelfPermission(context,Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED) scanning = true
                    else camera.launch(Manifest.permission.CAMERA)
                },modifier=Modifier.fillMaxWidth().heightIn(min=56.dp),shape=RoundedCornerShape(16.dp)) {
                    ScanGlyph(Modifier.size(22.dp)); Spacer(Modifier.width(10.dp)); Text("Ler QR Code",style=MaterialTheme.typography.titleMedium)
                }
                if (denied) TextButton(onClick={context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,"package:${context.packageName}".toUri()))}) {
                    Text("Permitir câmera nas configurações")
                }
                TextButton(onClick={custom=!custom},modifier=Modifier.fillMaxWidth()) {
                    Text(if(custom) "Usar endereço do QR" else "Editar endereço do servidor")
                    Icon(if(custom) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,null)
                }
                if(custom) OutlinedTextField(lan,{ lan = it.take(160) },Modifier.fillMaxWidth(),singleLine=true,
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Uri),
                    label={ Text("URL LAN opcional") },placeholder={Text("https://192.168.1.10")},
                    supportingText={Text("Em branco, usa o endereço do QR.")})
                Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Default.Lock,null,Modifier.size(17.dp),tint=palette.primary)
                    Text("Use HTTPS em IP privado (LAN/Tailscale) ou hostname interno. Em HTTP, o token trafega em texto claro.",style=MaterialTheme.typography.bodySmall,color=palette.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable private fun Credentials(setup: Boolean, submit: (String,String,String) -> Unit) {
    var pattern by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var panic by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    var confirmPanic by remember { mutableStateOf("") }
    Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.SpaceBetween) {
        Text("Padrão · ${pattern.length} de 9")
        TextButton(onClick={pattern=""}) { Text("Refazer") }
    }
    Text("Toque em 4 a 9 pontos na ordem desejada.",style=MaterialTheme.typography.bodySmall)
    Column(Modifier.fillMaxWidth(),horizontalAlignment=Alignment.CenterHorizontally) {
        repeat(3) { row -> Row {
            repeat(3) { col ->
                val value = ('1'.code + 3*row+col).toChar()
                val pos = pattern.indexOf(value)
                Surface(onClick={ if (pos<0) pattern += value },shape=CircleShape,
                    color=if(pos<0) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.primary,
                    contentColor=if(pos<0) palette.onSurface else palette.onPrimary,
                    modifier=Modifier.padding(6.dp).size(52.dp).semantics {contentDescription="Ponto $value"}) {
                    Box(contentAlignment=Alignment.Center) { Text(if(pos<0) "•" else if(setup) "${pos+1}" else "✓",fontSize=22.sp) }
                }
            }
        } }
    }
    Pin("PIN · 6 a 12 dígitos",pin) { pin=it }
    if (setup) {
        Pin("Repita o PIN",repeat) { repeat=it }
        Pin("PIN de pânico",panic) { panic=it }
        Pin("Repita o PIN de pânico",confirmPanic) { confirmPanic=it }
        Text("O PIN de pânico ou 5 erros consecutivos apagam o espelho e as chaves deste aparelho. O cofre do servidor não será apagado.",color=MaterialTheme.colorScheme.error)
        if (panic.isNotEmpty() && panic==pin) Text("Escolha PINs diferentes.")
        if (repeat.length>=6 && repeat!=pin) Text("Os PINs não coincidem.",color=palette.error)
        if (confirmPanic.length>=6 && confirmPanic!=panic) Text("Os PINs de pânico não coincidem.",color=palette.error)
    }
    Button(onClick={submit(pattern,pin,panic)},modifier=Modifier.fillMaxWidth().heightIn(min=54.dp),
        shape=RoundedCornerShape(16.dp),
        colors=ButtonDefaults.buttonColors(disabledContainerColor=palette.surfaceVariant,disabledContentColor=palette.onSurfaceVariant),
        enabled=pattern.length>=4 && pin.length>=6 && (!setup || (repeat==pin && panic.length>=6 && panic!=pin && panic==confirmPanic))) {
        Text(if (setup) "Proteger e sincronizar" else "Destrancar",style=MaterialTheme.typography.titleMedium)
    }
}

@Composable private fun Pin(title:String,value:String,change:(String)->Unit) {
    OutlinedTextField(value,{ if (it.length<=12 && it.all { c -> c in '0'..'9' }) change(it) },
        Modifier.fillMaxWidth(),label={Text(title)},singleLine=true,
        keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.NumberPassword),visualTransformation=PasswordVisualTransformation())
}

@Composable fun Preferences(url:String,device:String,minutes:Int,timeout:(Int)->Unit,back:()->Unit,lock:()->Unit,unpair:()->Unit) {
    var confirm by remember { mutableStateOf(false) }
    BackHandler(onBack=back)
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),verticalArrangement=Arrangement.spacedBy(16.dp)) {
        TextButton(onClick=back){ Icon(Icons.AutoMirrored.Filled.ArrowBack,null); Text("  Meu cofre") }
        Text("Preferências",style=MaterialTheme.typography.headlineMedium,fontWeight=FontWeight.Bold)
        Surface(Modifier.fillMaxWidth(),shape=RoundedCornerShape(20.dp), border=BorderStroke(1.dp,palette.outlineVariant)) {
            Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
                Text("Servidor LAN",style=MaterialTheme.typography.titleMedium)
                Text(url,color=palette.primary)
                Text(device,style=MaterialTheme.typography.bodySmall,color=palette.onSurfaceVariant)
            }
        }
        Text("Trancar por inatividade · minutos",style=MaterialTheme.typography.titleMedium)
        Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(5.dp)) { listOf(1,5,15,30,60).forEach { n ->
            FilterChip(selected=minutes==n,onClick={timeout(n)},label={Text(n.toString())})
        } }
        Text("O cofre também tranca ao sair do aplicativo ou desligar a tela. Ao escolher fotos, vídeos ou arquivos pelo seletor do Android, a sessão permanece aberta dentro do tempo de inatividade.",color=palette.onSurfaceVariant)
        Button(onClick=lock,modifier=Modifier.fillMaxWidth().heightIn(min=52.dp),shape=RoundedCornerShape(16.dp)) {
            Icon(Icons.Default.Lock,null); Text("  Trancar")
        }
        OutlinedButton(onClick={confirm=true},modifier=Modifier.fillMaxWidth().heightIn(min=52.dp),shape=RoundedCornerShape(16.dp)) {
            Text("Revogar e desparear",color=palette.error)
        }
    }
    if (confirm) AlertDialog(onDismissRequest={confirm=false},title={Text("Desparear aparelho?")},
        text={Text("As chaves e o espelho local serão apagados. Sem conexão LAN, revogue também o ID na Web. Nenhum arquivo do servidor será excluído.")},
        confirmButton={TextButton(onClick=unpair){Text("Desparear")}},dismissButton={TextButton(onClick={confirm=false}){Text("Cancelar")}})
}
