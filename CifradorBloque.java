/**
 *  CifradorBloque.java
 *
 *  Un cifrador de bloque SOLO sabe transformar un bloque de tamaño fijo:
 *      cifrarBloque:    C = E_K(P)
 *      descifrarBloque: P = D_K(C)
 *
 *  Los modos de operación (ModoECB, ModoCBC, ModoCFB) trabajan sobre
 *  esta interfaz, así que sirven igual para Hill, DES y AES.
 *
 *  Implementaciones:
 *   - CifradorBloqueJCA -> AES y DES de la biblioteca (un bloque a la vez)
 *   - CifradorHill      -> Hill implementado (mod 256)
 * =====================================================================
 */
public interface CifradorBloque {

    /** Tamaño del bloque en bytes (AES 16, DES 8, Hill n). */
    int getTamBloque();

    /** C = E_K(P) para exactamente un bloque. */
    byte[] cifrarBloque(byte[] bloque);

    /** P = D_K(C) para exactamente un bloque. */
    byte[] descifrarBloque(byte[] bloque);

    /** Nombre para mostrar (por ejemplo "AES-128" o "Hill 3x3"). */
    String getNombre();

    /** Garantiza que solo se procese un bloque completo por llamada. */
    static void validarTamanio(byte[] bloque, int tamBloque) {
        if (bloque.length != tamBloque) {
            throw new IllegalArgumentException(
                "Se esperaba un bloque de " + tamBloque + " bytes y llegaron " + bloque.length);
        }
    }
}
