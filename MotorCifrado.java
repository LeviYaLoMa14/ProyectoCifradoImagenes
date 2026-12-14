import java.security.SecureRandom;
import java.util.function.DoubleConsumer;

/**
 * =====================================================================
 *  MotorCifrado.java - une algoritmo + modo + llave
 * ---------------------------------------------------------------------
 *  Recibe la secuencia de bytes RGB de la imagen y produce un
 *  ArchivoCifrado (y al revés). La interfaz solo llama a este motor.
 * =====================================================================
 */
public final class MotorCifrado {

    public static final String[] ALGORITMOS = {"HILL", "DES", "AES", "RSA"};
    public static final String[] MODOS = {"ECB", "CBC", "CFB"};

    private MotorCifrado() { }

    /** Llaves actuales de cada algoritmo (las llena el módulo de llaves). */
    public static class Llavero {
        public byte[] aes;
        public byte[] des;
        public int[][] hill;
        public RSA.Llaves rsa;
    }

    public static boolean esSimetricoOHill(String algoritmo) {
        return !algoritmo.equals("RSA");
    }

    /** Crea el cifrador de bloque (Hill, DES o AES) con su llave, validándola. */
    public static CifradorBloque crearCifradorBloque(String algoritmo, Llavero ll) {
        return switch (algoritmo) {
            case "HILL" -> {
                if (ll.hill == null) throw new IllegalStateException("Falta generar o cargar la llave Hill.");
                yield new CifradorHill(ll.hill);
            }
            case "DES" -> {
                if (ll.des == null) throw new IllegalStateException("Falta generar o cargar la llave DES.");
                if (!GestorLlaves.sinErrores(GestorLlaves.validarDES(ll.des)))
                    throw new IllegalStateException("La llave DES no es válida (revisa el módulo de llaves).");
                yield new CifradorBloqueJCA("DES", ll.des);
            }
            case "AES" -> {
                if (ll.aes == null) throw new IllegalStateException("Falta generar o cargar la llave AES.");
                if (!GestorLlaves.sinErrores(GestorLlaves.validarAES(ll.aes)))
                    throw new IllegalStateException("La llave AES no es válida (revisa el módulo de llaves).");
                yield new CifradorBloqueJCA("AES", ll.aes);
            }
            default -> throw new IllegalArgumentException("No es un cifrador de bloque: " + algoritmo);
        };
    }

    /** Cifra la secuencia RGB de la imagen. */
    public static ArchivoCifrado cifrar(ImagenUtil.DatosImagen img, String algoritmo, String modo,
                                        Llavero ll, DoubleConsumer progreso) {
        byte[] claro = img.rgb();
        byte[] hash = GestorLlaves.sha256(claro);
        String nombre = img.archivo().getName();

        if (algoritmo.equals("RSA")) {
            if (ll.rsa == null) throw new IllegalStateException("Falta generar o cargar la llave RSA.");
            byte[] datos = RSA.cifrar(claro, ll.rsa, progreso);
            return new ArchivoCifrado("RSA", "BLOQUES", "RSA-" + ll.rsa.bits(), nombre,
                    img.ancho(), img.alto(), claro.length, new byte[0], hash, datos);
        }

        CifradorBloque cb = crearCifradorBloque(algoritmo, ll);
        ModoOperacion m = ModoOperacion.crear(modo, cb);
        m.setProgreso(progreso);
        byte[] iv = new byte[0];
        if (m.usaIV()) {
            iv = new byte[cb.getTamBloque()];
            new SecureRandom().nextBytes(iv);           // IV aleatorio, distinto cada vez
        }
        byte[] datos = m.cifrar(claro, iv);
        return new ArchivoCifrado(algoritmo, modo, cb.getNombre(), nombre,
                img.ancho(), img.alto(), claro.length, iv, hash, datos);
    }

    /** Descifra un ArchivoCifrado con las llaves actuales. Regresa los bytes RGB. */
    public static byte[] descifrar(ArchivoCifrado a, Llavero ll, DoubleConsumer progreso) {
        byte[] claro;
        if (a.algoritmo().equals("RSA")) {
            if (ll.rsa == null || !ll.rsa.esPrivada())
                throw new IllegalStateException("Para descifrar RSA se necesita la llave PRIVADA.");
            claro = RSA.descifrar(a.datos(), a.longitudOriginal(), ll.rsa, progreso);
        } else {
            CifradorBloque cb = crearCifradorBloque(a.algoritmo(), ll);
            ModoOperacion m = ModoOperacion.crear(a.modo(), cb);
            m.setProgreso(progreso);
            try {
                claro = m.descifrar(a.datos(), a.iv());
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("No se pudo descifrar: " + e.getMessage()
                        + "\n¿La llave es la misma que se usó para cifrar?");
            }
        }
        if (claro.length != a.longitudOriginal())
            throw new IllegalStateException("La longitud descifrada no coincide: llave incorrecta.");
        return claro;
    }
}
