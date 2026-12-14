import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * =====================================================================
 *  CifradorBloqueJCA.java - AES y DES, UN bloque a la vez
 * ---------------------------------------------------------------------
 *  Es el ÚNICO archivo del proyecto que usa javax.crypto.Cipher.
 *
 *  Se pide "ALG/ECB/NoPadding" porque Java no permite pedir el cifrador
 *  sin modo, pero aplicar ECB a UN solo bloque es simplemente E_K(bloque):
 *  no hay más bloques que recorrer ni encadenar. Además validarTamanio()
 *  impide que se le pase más de un bloque.
 * =====================================================================
 */
public class CifradorBloqueJCA implements CifradorBloque {

    private final Cipher cifrador;
    private final Cipher descifrador;
    private final int tamBloque;
    private final String nombre;

    /**
     * @param algoritmo "AES" o "DES"
     * @param llave     bytes de la llave (AES 16/24/32, DES 8)
     */
    public CifradorBloqueJCA(String algoritmo, byte[] llave) {
        try {
            SecretKeySpec spec = new SecretKeySpec(llave, algoritmo);
            cifrador = Cipher.getInstance(algoritmo + "/ECB/NoPadding");
            cifrador.init(Cipher.ENCRYPT_MODE, spec);
            descifrador = Cipher.getInstance(algoritmo + "/ECB/NoPadding");
            descifrador.init(Cipher.DECRYPT_MODE, spec);
            tamBloque = cifrador.getBlockSize();
            nombre = algoritmo.equals("AES") ? "AES-" + llave.length * 8 : algoritmo;
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Llave inválida para " + algoritmo + ": " + e.getMessage(), e);
        }
    }

    @Override public int getTamBloque() { return tamBloque; }
    @Override public String getNombre()  { return nombre; }

    @Override
    public byte[] cifrarBloque(byte[] bloque) {
        CifradorBloque.validarTamanio(bloque, tamBloque);
        try {
            return cifrador.doFinal(bloque);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) {
        CifradorBloque.validarTamanio(bloque, tamBloque);
        try {
            return descifrador.doFinal(bloque);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
