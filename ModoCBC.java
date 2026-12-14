import java.util.Arrays;

/**
 * =====================================================================
 *  MODO CBC (Cipher Block Chaining)
 * ---------------------------------------------------------------------
 *      Cifrar:     C_0 = E_K(P_0 ⊕ IV)
 *                  C_i = E_K(P_i ⊕ C_(i-1))
 *
 *      Descifrar:  P_0 = D_K(C_0) ⊕ IV
 *                  P_i = D_K(C_i) ⊕ C_(i-1)
 *
 *  El XOR con el bloque cifrado anterior hace que bloques claros iguales
 *  den bloques cifrados distintos: la imagen se ve como ruido.
 *  Usa relleno PKCS#7 para completar el último bloque.
 * =====================================================================
 */
public class ModoCBC extends ModoOperacion {

    public ModoCBC(CifradorBloque cifrador) {
        super(cifrador);
    }

    @Override public String getNombre() { return "CBC"; }
    @Override public boolean usaIV()    { return true; }

    @Override
    public byte[] cifrar(byte[] datos, byte[] iv) {
        validarIV(iv);
        int n = cifrador.getTamBloque();
        byte[] claro = Relleno.agregar(datos, n);
        byte[] resultado = new byte[claro.length];
        int bloques = claro.length / n;

        byte[] anterior = iv.clone();                                       // C_(-1) = IV
        for (int i = 0; i < bloques; i++) {
            int inicio = i * n;
            byte[] bloque = Arrays.copyOfRange(claro, inicio, inicio + n);  // P_i
            byte[] mezclado = xor(bloque, anterior, n);                     // P_i ⊕ C_(i-1)
            byte[] cifrado = cifrador.cifrarBloque(mezclado);               // C_i
            System.arraycopy(cifrado, 0, resultado, inicio, n);
            anterior = cifrado;                                             // encadenamiento
            reportar(i + 1, bloques);
        }
        return resultado;
    }

    @Override
    public byte[] descifrar(byte[] datos, byte[] iv) {
        validarIV(iv);
        int n = cifrador.getTamBloque();
        if (datos.length % n != 0)
            throw new IllegalArgumentException("Los datos cifrados en CBC deben ser múltiplo de " + n);
        byte[] resultado = new byte[datos.length];
        int bloques = datos.length / n;

        byte[] anterior = iv.clone();
        for (int i = 0; i < bloques; i++) {
            int inicio = i * n;
            byte[] cifrado = Arrays.copyOfRange(datos, inicio, inicio + n); // C_i
            byte[] mezclado = cifrador.descifrarBloque(cifrado);            // P_i ⊕ C_(i-1)
            byte[] claro = xor(mezclado, anterior, n);                      // P_i
            System.arraycopy(claro, 0, resultado, inicio, n);
            anterior = cifrado;            // el anterior es el C_i CIFRADO, no el claro
            reportar(i + 1, bloques);
        }
        return Relleno.quitar(resultado, n);
    }
}
