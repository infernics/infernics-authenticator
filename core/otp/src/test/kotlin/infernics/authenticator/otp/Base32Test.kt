package infernics.authenticator.otp

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Base32Test {
    @Test
    fun decodesAndEncodesRfc4648Examples() {
        val decoded = Base32.decode("JBSWY3DPEHPK3PXP")
        assertEquals("JBSWY3DPEHPK3PXP", Base32.encode(decoded))
        assertContentEquals("foobar".toByteArray(), Base32.decode("MZXW6YTBOI======"))
    }

    @Test
    fun acceptsWhitespaceAndHyphens() {
        assertContentEquals(Base32.decode("JBSWY3DPEHPK3PXP"), Base32.decode("jbsw-y3dp ehpk-3pxp"))
    }

    @Test
    fun rejectsMalformedSecrets() {
        assertFailsWith<IllegalArgumentException> { Base32.decode("") }
        assertFailsWith<IllegalArgumentException> { Base32.decode("ABC0") }
        assertFailsWith<IllegalArgumentException> { Base32.decode("A=======") }
        assertFailsWith<IllegalArgumentException> { Base32.decode("AB=C") }
    }
}
