import java.util.Arrays;

/**
 * =====================================================================
 *  Relleno.java - relleno PKCS#7 (implementación propia)
 * ---------------------------------------------------------------------
 *  ECB y CBC solo pueden procesar bloques COMPLETOS. Si faltan k bytes
 *  para completar el último bloque, se agregan k bytes con valor k.
 *  Si los datos ya son múltiplo del bloque, se agrega un bloque entero
 *  (así al descifrar SIEMPRE hay relleno que quitar y no hay ambigüedad).
 *
 *  Ejemplo con bloque de 8:  [.. .. .. .. .. ] -> [.. .. .. .. .. 03 03 03]
 * =====================================================================
 */
public final class Relleno {

    private Relleno() { }

    public static byte[] agregar(byte[] datos, int tamBloque) {
        int k = tamBloque - (datos.length % tamBloque);        // 1..tamBloque
        byte[] r = Arrays.copyOf(datos, datos.length + k);
        for (int i = datos.length; i < r.length; i++) r[i] = (byte) k;
        return r;
    }

    public static byte[] quitar(byte[] datos, int tamBloque) {
        if (datos.length == 0 || datos.length % tamBloque != 0)
            throw new IllegalArgumentException("Longitud inválida para quitar el relleno.");
        int k = datos[datos.length - 1] & 0xFF;
        if (k < 1 || k > tamBloque)
            throw new IllegalArgumentException("Relleno inválido (¿llave o modo incorrectos?).");
        for (int i = datos.length - k; i < datos.length; i++)
            if ((datos[i] & 0xFF) != k)
                throw new IllegalArgumentException("Relleno inválido (¿llave o modo incorrectos?).");
        return Arrays.copyOf(datos, datos.length - k);
    }
}
