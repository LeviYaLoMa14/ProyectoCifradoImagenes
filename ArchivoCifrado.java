import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * =====================================================================
 *  ArchivoCifrado.java - exportación de los datos cifrados (.cif)
 * ---------------------------------------------------------------------
 *  Estructura del archivo (binario):
 *
 *    "CIFIMG"            identificador del formato
 *    versión             int
 *    algoritmo, modo     texto (HILL/DES/AES/RSA, ECB/CBC/CFB)
 *    detalle de llave    texto (p. ej. "AES-128", "Hill 3x3", "RSA-1024")
 *    nombre original     texto
 *    ancho, alto         int
 *    longitud original   int  (bytes RGB antes de cifrar)
 *    IV                  int + bytes (0 bytes en ECB y RSA)
 *    SHA-256 original    32 bytes (para validar al descifrar)
 *    datos cifrados      int + bytes
 *
 *  La LLAVE nunca se guarda aquí: sin ella no se puede descifrar.
 * =====================================================================
 */
public record ArchivoCifrado(String algoritmo, String modo, String detalleLlave, String nombreOriginal,
                             int ancho, int alto, int longitudOriginal, byte[] iv,
                             byte[] sha256Original, byte[] datos) {

    private static final String MAGICO = "CIFIMG";
    private static final int VERSION = 1;

    public void escribir(File f) throws IOException {
        try (DataOutputStream out = new DataOutputStream(
                new BufferedOutputStream(new FileOutputStream(f)))) {
            out.writeUTF(MAGICO);
            out.writeInt(VERSION);
            out.writeUTF(algoritmo);
            out.writeUTF(modo);
            out.writeUTF(detalleLlave);
            out.writeUTF(nombreOriginal);
            out.writeInt(ancho);
            out.writeInt(alto);
            out.writeInt(longitudOriginal);
            out.writeInt(iv.length);
            out.write(iv);
            out.write(sha256Original);
            out.writeInt(datos.length);
            out.write(datos);
        }
    }

    public static ArchivoCifrado leer(File f) throws IOException {
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new FileInputStream(f)))) {
            if (!MAGICO.equals(in.readUTF()))
                throw new IOException("El archivo no es un .cif de este programa.");
            int version = in.readInt();
            if (version != VERSION) throw new IOException("Versión de archivo no soportada: " + version);
            String algoritmo = in.readUTF();
            String modo = in.readUTF();
            String detalle = in.readUTF();
            String nombre = in.readUTF();
            int ancho = in.readInt();
            int alto = in.readInt();
            int longitud = in.readInt();
            byte[] iv = new byte[in.readInt()];
            in.readFully(iv);
            byte[] hash = new byte[32];
            in.readFully(hash);
            byte[] datos = new byte[in.readInt()];
            in.readFully(datos);
            return new ArchivoCifrado(algoritmo, modo, detalle, nombre, ancho, alto, longitud, iv, hash, datos);
        } catch (java.io.EOFException e) {
            throw new IOException("El archivo .cif está incompleto o dañado.");
        }
    }
}
