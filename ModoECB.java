import java.util.Arrays;

/**
 * =====================================================================
 *  MODO ECB (Electronic Codebook) - implementación propia
 * ---------------------------------------------------------------------
 *      Cifrar:     C_i = E_K(P_i)
 *      Descifrar:  P_i = D_K(C_i)
 *
 *  Cada bloque se cifra de forma independiente: bloques claros iguales
 *  producen bloques cifrados iguales, por eso se ve la silueta.
 *  Usa relleno PKCS#7 para completar el último bloque.
 * =====================================================================
 */
public class ModoECB extends ModoOperacion {

    public ModoECB(CifradorBloque cifrador) {
        super(cifrador);
    }

    @Override public String getNombre() { return "ECB"; }
    @Override public boolean usaIV()    { return false; }

    @Override
    public byte[] cifrar(byte[] datos, byte[] ivNoUsado) {
        int n = cifrador.getTamBloque();
        byte[] claro = Relleno.agregar(datos, n);          // múltiplo exacto de n
        byte[] resultado = new byte[claro.length];
        int bloques = claro.length / n;

        for (int i = 0; i < bloques; i++) {
            int inicio = i * n;
            byte[] bloque = Arrays.copyOfRange(claro, inicio, inicio + n);   // P_i
            byte[] cifrado = cifrador.cifrarBloque(bloque);                  // C_i = E_K(P_i)
            System.arraycopy(cifrado, 0, resultado, inicio, n);
            reportar(i + 1, bloques);
        }
        return resultado;
    }

    @Override
    public byte[] descifrar(byte[] datos, byte[] ivNoUsado) {
        int n = cifrador.getTamBloque();
        if (datos.length % n != 0)
            throw new IllegalArgumentException("Los datos cifrados en ECB deben ser múltiplo de " + n);
        byte[] resultado = new byte[datos.length];
        int bloques = datos.length / n;

        for (int i = 0; i < bloques; i++) {
            int inicio = i * n;
            byte[] bloque = Arrays.copyOfRange(datos, inicio, inicio + n);   // C_i
            byte[] claro = cifrador.descifrarBloque(bloque);                 // P_i = D_K(C_i)
            System.arraycopy(claro, 0, resultado, inicio, n);
            reportar(i + 1, bloques);
        }
        return Relleno.quitar(resultado, n);
    }
}
