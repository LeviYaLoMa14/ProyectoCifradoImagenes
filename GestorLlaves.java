import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.Set;

/**
 * =====================================================================
 *  GestorLlaves.java - generación, validación y archivos de llaves
 * ---------------------------------------------------------------------
 *  AES : 128, 192 o 256 bits. Aleatoria (SecureRandom) o derivada de
 *        una contraseña con SHA-256.
 *  DES : 64 bits (56 efectivos + 8 de paridad). Se ajusta la paridad
 *        impar de cada byte y se rechazan las llaves débiles y semidébiles.
 *  Hill: matriz n×n con det(K) impar (invertible módulo 256).
 *  RSA : ver RSA.java.
 *
 *  Las llaves se guardan en archivos de texto (.llave) con formato
 *  clave=valor, fáciles de abrir y revisar.
 * =====================================================================
 */
public final class GestorLlaves {

    private static final SecureRandom ALEATORIO = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private GestorLlaves() { }

    // ------------------------------------------------------------------
    //  Generación
    // ------------------------------------------------------------------

    public static byte[] generarAES(int bits) {
        byte[] k = new byte[bits / 8];
        ALEATORIO.nextBytes(k);
        return k;
    }

    public static byte[] generarDES() {
        byte[] k = new byte[8];
        do {
            ALEATORIO.nextBytes(k);
            ajustarParidad(k);
        } while (esDebilDES(k));
        return k;
    }

    public static int[][] generarHill(int n) {
        return MatrizMod.aleatoriaInvertible(n, CifradorHill.MODULO, ALEATORIO);
    }

    /** Deriva "bytes" bytes de una contraseña con SHA-256 (máximo 32). */
    public static byte[] derivarDeContrasena(String contrasena, int bytes) {
        byte[] hash = sha256(contrasena.getBytes(StandardCharsets.UTF_8));
        byte[] k = new byte[bytes];
        System.arraycopy(hash, 0, k, 0, bytes);
        return k;
    }

    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(datos);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------
    //  DES: paridad y llaves débiles
    // ------------------------------------------------------------------

    /** Cada byte de una llave DES debe tener un número IMPAR de bits en 1. */
    public static void ajustarParidad(byte[] k) {
        for (int i = 0; i < k.length; i++) {
            int b = k[i] & 0xFE;                              // 7 bits de llave
            int unos = Integer.bitCount(b);
            k[i] = (byte) (unos % 2 == 0 ? b | 1 : b);        // bit 0 = paridad
        }
    }

    public static boolean tieneParidadCorrecta(byte[] k) {
        for (byte b : k) if (Integer.bitCount(b & 0xFF) % 2 == 0) return false;
        return true;
    }

    /** Llaves débiles (4) y semidébiles (12) de DES: E_K(E_K(x)) = x o equivalentes. */
    private static final Set<String> DEBILES_DES = Set.of(
        "0101010101010101", "fefefefefefefefe", "e0e0e0e0f1f1f1f1", "1f1f1f1f0e0e0e0e",
        "01fe01fe01fe01fe", "fe01fe01fe01fe01", "1fe01fe00ef10ef1", "e01fe01ff10ef10e",
        "01e001e001f101f1", "e001e001f101f101", "1ffe1ffe0efe0efe", "fe1ffe1ffe0efe0e",
        "011f011f010e010e", "1f011f010e010e01", "e0fee0fef1fef1fe", "fee0fee0fef1fef1");

    public static boolean esDebilDES(byte[] k) {
        byte[] conParidad = k.clone();
        ajustarParidad(conParidad);
        return DEBILES_DES.contains(HEX.formatHex(conParidad));
    }

    // ------------------------------------------------------------------
    //  Validación (cada línea empieza con OK, AVISO o ERROR)
    // ------------------------------------------------------------------

    public static List<String> validarAES(byte[] k) {
        List<String> r = new ArrayList<>();
        if (k == null) { r.add("ERROR  no hay llave AES"); return r; }
        boolean tam = k.length == 16 || k.length == 24 || k.length == 32;
        r.add((tam ? "OK     " : "ERROR  ") + "longitud: " + k.length + " bytes = " + k.length * 8
              + " bits (válidas: 128, 192, 256)");
        if (tam) {
            boolean todosIguales = true;
            for (byte b : k) if (b != k[0]) { todosIguales = false; break; }
            r.add((todosIguales ? "AVISO  " : "OK     ") + (todosIguales
                    ? "todos los bytes son iguales: llave trivial, no se recomienda"
                    : "la llave no es trivial"));
            r.add("OK     prueba: D_K(E_K(x)) = x  -> " + pruebaBloque(new CifradorBloqueJCA("AES", k)));
        }
        return r;
    }

    public static List<String> validarDES(byte[] k) {
        List<String> r = new ArrayList<>();
        if (k == null) { r.add("ERROR  no hay llave DES"); return r; }
        if (k.length != 8) {
            r.add("ERROR  longitud: " + k.length + " bytes (DES usa 8 bytes = 64 bits)");
            return r;
        }
        r.add("OK     longitud: 8 bytes = 64 bits (56 efectivos + 8 de paridad)");
        r.add(tieneParidadCorrecta(k)
                ? "OK     paridad impar correcta en los 8 bytes"
                : "AVISO  la paridad no es impar (DES ignora esos bits; usa \"Ajustar paridad\")");
        r.add(esDebilDES(k)
                ? "ERROR  es una llave DÉBIL o SEMIDÉBIL de DES: no debe usarse"
                : "OK     no es llave débil ni semidébil");
        r.add("OK     prueba: D_K(E_K(x)) = x  -> " + pruebaBloque(new CifradorBloqueJCA("DES", k)));
        return r;
    }

    public static List<String> validarHill(int[][] k) {
        List<String> r = new ArrayList<>();
        String error = CifradorHill.validar(k);
        if (k != null && k.length >= 2) {
            int det = MatrizMod.determinante(k, CifradorHill.MODULO);
            r.add("OK     det(K) mod 256 = " + det);
            r.add((Aritmetica.mcd(det, 256) == 1 ? "OK     " : "ERROR  ")
                  + "mcd(" + det + ", 256) = " + Aritmetica.mcd(det, 256));
        }
        if (error != null) { r.add("ERROR  " + error); return r; }
        int det = MatrizMod.determinante(k, CifradorHill.MODULO);
        int detInv = Aritmetica.inversoModular(det, CifradorHill.MODULO);
        r.add("OK     det(K)^-1 mod 256 = " + detInv + "   (" + det + " · " + detInv + " mod 256 = 1)");
        CifradorHill hill = new CifradorHill(k);
        r.add("OK     K^-1 (mod 256) =\n" + MatrizMod.aTexto(hill.getInversa()));
        boolean id = MatrizMod.esIdentidad(MatrizMod.multiplicar(k, hill.getInversa(), CifradorHill.MODULO));
        r.add((id ? "OK     " : "ERROR  ") + "K · K^-1 = I (mod 256)");
        r.add("OK     prueba: D_K(E_K(x)) = x  -> " + pruebaBloque(hill));
        return r;
    }

    public static boolean sinErrores(List<String> validacion) {
        return validacion.stream().noneMatch(s -> s.startsWith("ERROR"));
    }

    private static String pruebaBloque(CifradorBloque c) {
        byte[] x = new byte[c.getTamBloque()];
        ALEATORIO.nextBytes(x);
        return java.util.Arrays.equals(c.descifrarBloque(c.cifrarBloque(x)), x) ? "correcto" : "FALLA";
    }

    // ------------------------------------------------------------------
    //  Archivos de llaves (.llave)
    // ------------------------------------------------------------------

    public static void guardarSimetrica(File f, String algoritmo, byte[] k) throws IOException {
        Properties p = new Properties();
        p.setProperty("tipo", algoritmo);
        p.setProperty("llave", HEX.formatHex(k));
        guardar(f, p, "Llave " + algoritmo + " (" + k.length * 8 + " bits) - hexadecimal");
    }

    public static void guardarHill(File f, int[][] k) throws IOException {
        Properties p = new Properties();
        p.setProperty("tipo", "HILL");
        p.setProperty("n", String.valueOf(k.length));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < k.length; i++) {
            if (i > 0) sb.append(';');
            for (int j = 0; j < k.length; j++) {
                if (j > 0) sb.append(',');
                sb.append(k[i][j]);
            }
        }
        p.setProperty("matriz", sb.toString());
        guardar(f, p, "Llave Hill " + k.length + "x" + k.length + " (filas separadas por ';')");
    }

    public static void guardarRSA(File f, RSA.Llaves k, boolean privada) throws IOException {
        Properties p = new Properties();
        p.setProperty("tipo", privada ? "RSA-PRIVADA" : "RSA-PUBLICA");
        p.setProperty("n", k.n().toString(16));
        p.setProperty("e", k.e().toString(16));
        if (privada) {
            p.setProperty("d", k.d().toString(16));
            p.setProperty("p", k.p().toString(16));
            p.setProperty("q", k.q().toString(16));
        }
        guardar(f, p, "Llave RSA " + (privada ? "PRIVADA" : "PUBLICA") + " de " + k.bits()
                + " bits (valores en hexadecimal)");
    }

    /** Lee un archivo de llave. Regresa sus propiedades (incluye "tipo"). */
    public static Properties cargar(File f) throws IOException {
        Properties p = new Properties();
        try (Reader r = new FileReader(f, StandardCharsets.UTF_8)) {
            p.load(r);
        }
        if (p.getProperty("tipo") == null) throw new IOException("El archivo no es una llave de este programa.");
        return p;
    }

    public static byte[] leerSimetrica(Properties p) {
        return HEX.parseHex(p.getProperty("llave").trim());
    }

    public static int[][] leerHill(Properties p) {
        String[] filas = p.getProperty("matriz").trim().split(";");
        int[][] k = new int[filas.length][];
        for (int i = 0; i < filas.length; i++) {
            String[] v = filas[i].split(",");
            k[i] = new int[v.length];
            for (int j = 0; j < v.length; j++) k[i][j] = Integer.parseInt(v[j].trim());
        }
        return k;
    }

    public static RSA.Llaves leerRSA(Properties p) {
        BigInteger n = new BigInteger(p.getProperty("n").trim(), 16);
        BigInteger e = new BigInteger(p.getProperty("e").trim(), 16);
        if (!"RSA-PRIVADA".equals(p.getProperty("tipo"))) return new RSA.Llaves(n, e, null, null, null);
        return new RSA.Llaves(n, e,
                new BigInteger(p.getProperty("d").trim(), 16),
                new BigInteger(p.getProperty("p").trim(), 16),
                new BigInteger(p.getProperty("q").trim(), 16));
    }

    private static void guardar(File f, Properties p, String comentario) throws IOException {
        try (Writer w = new FileWriter(f, StandardCharsets.UTF_8)) {
            p.store(w, comentario);
        }
    }
}
