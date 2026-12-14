import java.awt.image.BufferedImage;
import java.io.File;

/**
 * Estado compartido entre los módulos de la interfaz:
 * imagen cargada, configuración, llaves y últimos resultados.
 */
public class Estado {

    // Módulo 1: carga de archivos
    ImagenUtil.DatosImagen imagen;

    // Módulo 2: configuración
    String algoritmo = "AES";
    String modo = "CBC";

    // Módulo 3: llaves
    final MotorCifrado.Llavero llavero = new MotorCifrado.Llavero();

    // Módulo 4: cifrado y descifrado
    ArchivoCifrado cifrado;              // último cifrado (en memoria o abierto de un .cif)
    BufferedImage imagenCifrada;         // visualización de los bytes cifrados
    byte[] rgbRecuperado;                // bytes RGB después de descifrar
    BufferedImage imagenRecuperada;
    File archivoRecuperado;              // dónde se guardó la imagen recuperada (si se guardó)

    /** Nombre de la llave del algoritmo indicado, o null si aún no existe. */
    String descripcionLlave(String alg) {
        MotorCifrado.Llavero ll = llavero;
        return switch (alg) {
            case "AES" -> ll.aes == null ? null : "AES-" + ll.aes.length * 8;
            case "DES" -> ll.des == null ? null : "DES (64 bits, 56 efectivos)";
            case "HILL" -> ll.hill == null ? null : "Hill " + ll.hill.length + "x" + ll.hill.length;
            case "RSA" -> ll.rsa == null ? null
                    : "RSA-" + ll.rsa.bits() + (ll.rsa.esPrivada() ? " (pública + privada)" : " (solo pública)");
            default -> null;
        };
    }

    static String nombreAlgoritmo(String alg) {
        return alg.equals("HILL") ? "Hill" : alg;
    }
}
