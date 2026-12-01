package infernics.authenticator

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        setContent {
            AuthenticatorTheme {
                AuthenticatorStartScreen()
            }
        }
    }
}

private object AuthenticatorPalette {
    val Background = Color(0xFF101116)
    val Surface = Color(0xFF191B23)
    val Primary = Color(0xFFB4C0DE)
    val Text = Color(0xFFF0F1F6)
    val Muted = Color(0xFF9297A7)
}

@Composable
private fun AuthenticatorTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = androidx.compose.material3.darkColorScheme(
            primary = AuthenticatorPalette.Primary,
            background = AuthenticatorPalette.Background,
            surface = AuthenticatorPalette.Surface,
            onBackground = AuthenticatorPalette.Text,
            onSurface = AuthenticatorPalette.Text
        ),
        content = content
    )
}

@Composable
private fun AuthenticatorStartScreen() {
    Surface(modifier = Modifier.fillMaxSize(), color = AuthenticatorPalette.Background) {
        Box(modifier = Modifier.fillMaxSize().padding(28.dp)) {
            Column(
                modifier = Modifier.align(Alignment.Center),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Text(
                    text = "INFERNICS",
                    color = AuthenticatorPalette.Muted,
                    fontSize = 12.sp,
                    letterSpacing = 4.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.height(14.dp))
                Text(
                    text = "Authenticator",
                    color = AuthenticatorPalette.Text,
                    fontSize = 29.sp,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    text = "Private · Offline · Encrypted",
                    color = AuthenticatorPalette.Muted,
                    fontSize = 13.sp,
                    letterSpacing = 0.4.sp
                )
                Spacer(Modifier.height(36.dp))
                Text(
                    text = "Security core is being prepared",
                    color = AuthenticatorPalette.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "This development build does not store accounts or generate production codes yet.",
                    color = AuthenticatorPalette.Muted,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center,
                    lineHeight = 18.sp
                )
            }
            Text(
                text = "ALPHA 0.1.0",
                modifier = Modifier.align(Alignment.BottomCenter),
                color = AuthenticatorPalette.Muted,
                fontSize = 10.sp,
                letterSpacing = 2.sp
            )
        }
    }
}
