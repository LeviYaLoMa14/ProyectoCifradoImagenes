import java.util.Arrays;

/**
 * =====================================================================
 *  MODO CFB (Cipher Feedback) - implementación propia
 * ---------------------------------------------------------------------
 *  Se usa CFB con segmento del tamaño del bloque (CFB-128 en AES,
 *  CFB-64 en DES, CFB-8n en Hill):
 *
 *      Cifrar:     C_0 = P_0 ⊕ E_K(IV)
 *                  C_i = P_i ⊕ E_K(C_(i-1))
 *
 *      Descifrar:  P_0 = C_0 ⊕ E_K(IV)
 *                  P_i = C_i ⊕ E_K(C_(i-1))
 *
 *  Puntos importantes:
 *   - Convierte el cifrador de bloque en un cifrador de FLUJO: E_K genera
 *     un "flujo de llave" que se combina con XOR con los datos.
 *   - Al DESCIFRAR también se usa E_K (nunca D_K).
 *   - No necesita relleno: el último segmento puede ser incompleto y
 *     solo se usan los bytes necesarios del flujo de llave.
 * =====================================================================
 */
public class ModoCFB extends ModoOperacion {

    public ModoCFB(CifradorBloque cifrador) {
        super(cifrador);
    }

    @Override public String getNombre() { return "CFB"; }
    @Override public boolean usaIV()    { return true; }

    @Override
    public byte[] cifrar(byte[] datos, byte[] iv) {
        validarIV(iv);
        int n = cifrador.getTamBloque();
        byte[] resultado = new byte[datos.length];                 // mismo tamaño: sin relleno
        int segmentos = (datos.length + n - 1) / n;                // redondeo hacia arriba

        byte[] anterior = iv.clone();
        for (int i = 0; i < segmentos; i++) {
            int inicio = i * n;
            int largo = Math.min(n, datos.length - inicio);        // el último puede ser menor
            byte[] flujo = cifrador.cifrarBloque(anterior);        // E_K(C_(i-1))
            byte[] claro = Arrays.copyOfRange(datos, inicio, inicio + largo);
            byte[] cifrado = xor(claro, flujo, largo);             // C_i = P_i ⊕ flujo
            System.arraycopy(cifrado, 0, resultado, inicio, largo);
            anterior = cifrado;                                    // retroalimentación
            reportar(i + 1, segmentos);
        }
        return resultado;
    }

    @Override
    public byte[] descifrar(byte[] datos, byte[] iv) {
        validarIV(iv);
        int n = cifrador.getTamBloque();
        byte[] resultado = new byte[datos.length];
        int segmentos = (datos.length + n - 1) / n;

        byte[] anterior = iv.clone();
        for (int i = 0; i < segmentos; i++) {
            int inicio = i * n;
            int largo = Math.min(n, datos.length - inicio);
            byte[] flujo = cifrador.cifrarBloque(anterior);        // E_K, NO D_K
            byte[] cifrado = Arrays.copyOfRange(datos, inicio, inicio + largo);
            byte[] claro = xor(cifrado, flujo, largo);             // P_i = C_i ⊕ flujo
            System.arraycopy(claro, 0, resultado, inicio, largo);
            anterior = cifrado;                                    // retroalimenta el CIFRADO
            reportar(i + 1, segmentos);
        }
        return resultado;
    }
}
