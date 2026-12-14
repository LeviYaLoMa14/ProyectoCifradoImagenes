import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.DoubleConsumer;
import java.util.stream.IntStream;

/**
 * =====================================================================
 *  RSA.java - criptografía asimétrica (implementación propia)
 * ---------------------------------------------------------------------
 *  Generación de llaves:
 *    1. Se eligen dos primos grandes distintos p y q.
 *    2. n = p·q            φ(n) = (p-1)(q-1)
 *    3. e = 65537 con mcd(e, φ(n)) = 1
 *    4. d = e^-1 mod φ(n)  (con NUESTRO Algoritmo de Euclides Extendido)
 *    Llave pública: (n, e)      Llave privada: (n, d) [+ p, q para TCR]
 *
 *  Cifrado:     c = m^e mod n
 *  Descifrado:  m = c^d mod n, acelerado con el Teorema Chino del Residuo:
 *      m1 = c^(d mod (p-1)) mod p
 *      m2 = c^(d mod (q-1)) mod q
 *      h  = q^-1 · (m1 - m2) mod p
 *      m  = m2 + h·q
 *
 *  De la biblioteca solo se usa BigInteger (números grandes, modPow y
 *  la búsqueda de primos). Las llaves se validan con Miller-Rabin.
 *
 *  Aplicado a una imagen: los bytes se parten en bloques de k bytes,
 *  con k = (bits(n) - 1) / 8, para garantizar que cada bloque m < n.
 *  Cada bloque cifrado ocupa bytes(n), así que el cifrado crece un poco.
 *  Es RSA sin relleno OAEP: es determinista, igual que ECB.
 * =====================================================================
 */
public final class RSA {

    public static final BigInteger E_ESTANDAR = BigInteger.valueOf(65537);

    private RSA() { }

    /** Llaves RSA. La pública solo tiene n y e (d, p y q en null). */
    public record Llaves(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q) {

        public boolean esPrivada() { return d != null; }

        public Llaves soloPublica() { return new Llaves(n, e, null, null, null); }

        public int bits() { return n.bitLength(); }
    }

    // ------------------------------------------------------------------
    //  Generación y validación de llaves
    // ------------------------------------------------------------------

    public static Llaves generar(int bitsModulo) {
        SecureRandom aleatorio = new SecureRandom();
        int bitsPrimo = bitsModulo / 2;
        while (true) {
            BigInteger p = BigInteger.probablePrime(bitsPrimo, aleatorio);
            BigInteger q = BigInteger.probablePrime(bitsPrimo, aleatorio);
            if (p.equals(q)) continue;
            BigInteger n = p.multiply(q);
            if (n.bitLength() != bitsModulo) continue;             // que n tenga los bits pedidos
            BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
            if (!Aritmetica.mcd(E_ESTANDAR, phi).equals(BigInteger.ONE)) continue;
            BigInteger d = Aritmetica.inversoModular(E_ESTANDAR, phi);   // nuestro AEE
            return new Llaves(n, E_ESTANDAR, d, p, q);
        }
    }

    /**
     * Valida las llaves. Regresa la lista de verificaciones con su resultado.
     * Cada línea empieza con "OK" o "ERROR".
     */
    public static List<String> validar(Llaves k) {
        List<String> r = new ArrayList<>();
        if (k == null || k.n() == null || k.e() == null) {
            r.add("ERROR  faltan n o e");
            return r;
        }
        agregar(r, k.n().bitLength() >= 512, "n tiene " + k.n().bitLength() + " bits (mínimo 512)");
        agregar(r, k.e().compareTo(BigInteger.ONE) > 0 && k.e().compareTo(k.n()) < 0, "1 < e < n");
        if (!k.esPrivada()) {
            r.add("OK     es una llave pública: solo sirve para cifrar");
            return r;
        }
        BigInteger p = k.p(), q = k.q();
        if (p == null || q == null) {
            r.add("ERROR  la llave privada debe incluir p y q");
            return r;
        }
        agregar(r, Aritmetica.esProbablePrimo(p, 40), "p es primo (Miller-Rabin, 40 rondas)");
        agregar(r, Aritmetica.esProbablePrimo(q, 40), "q es primo (Miller-Rabin, 40 rondas)");
        agregar(r, !p.equals(q), "p ≠ q");
        agregar(r, p.multiply(q).equals(k.n()), "n = p · q");
        BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        agregar(r, Aritmetica.mcd(k.e(), phi).equals(BigInteger.ONE), "mcd(e, φ(n)) = 1");
        agregar(r, k.e().multiply(k.d()).mod(phi).equals(BigInteger.ONE), "e · d ≡ 1 (mod φ(n))");

        // Prueba práctica: cifrar y descifrar un número aleatorio
        BigInteger m = new BigInteger(k.n().bitLength() - 2, new SecureRandom());
        BigInteger c = m.modPow(k.e(), k.n());
        agregar(r, descifrarNumero(c, k).equals(m), "prueba: (m^e)^d mod n = m");
        return r;
    }

    public static boolean esValida(Llaves k) {
        return validar(k).stream().noneMatch(s -> s.startsWith("ERROR"));
    }

    private static void agregar(List<String> r, boolean ok, String texto) {
        r.add((ok ? "OK     " : "ERROR  ") + texto);
    }

    // ------------------------------------------------------------------
    //  Operaciones con números
    // ------------------------------------------------------------------

    /** c = m^e mod n */
    public static BigInteger cifrarNumero(BigInteger m, Llaves k) {
        return m.modPow(k.e(), k.n());
    }

    /** m = c^d mod n usando el Teorema Chino del Residuo (≈ 3-4 veces más rápido). */
    public static BigInteger descifrarNumero(BigInteger c, Llaves k) {
        BigInteger p = k.p(), q = k.q();
        BigInteger dp = k.d().mod(p.subtract(BigInteger.ONE));
        BigInteger dq = k.d().mod(q.subtract(BigInteger.ONE));
        BigInteger qInv = Aritmetica.inversoModular(q, p);
        BigInteger m1 = c.mod(p).modPow(dp, p);
        BigInteger m2 = c.mod(q).modPow(dq, q);
        BigInteger h = qInv.multiply(m1.subtract(m2)).mod(p);
        return m2.add(h.multiply(q));
    }

    // ------------------------------------------------------------------
    //  Operaciones con bytes (la imagen)
    // ------------------------------------------------------------------

    /** Bytes de texto claro por bloque: garantiza m < n. */
    public static int tamBloqueClaro(Llaves k)   { return (k.n().bitLength() - 1) / 8; }

    /** Bytes de cada bloque cifrado: los que ocupa n. */
    public static int tamBloqueCifrado(Llaves k) { return (k.n().bitLength() + 7) / 8; }

    /**
     * Cifra los datos bloque por bloque. Como cada bloque es independiente,
     * se procesan en paralelo para aprovechar todos los núcleos del CPU.
     */
    public static byte[] cifrar(byte[] datos, Llaves k, DoubleConsumer progreso) {
        int tc = tamBloqueClaro(k), tx = tamBloqueCifrado(k);
        int bloques = (datos.length + tc - 1) / tc;
        byte[] salida = new byte[bloques * tx];
        AtomicInteger hechos = new AtomicInteger();

        IntStream.range(0, bloques).parallel().forEach(i -> {
            int inicio = i * tc;
            int largo = Math.min(tc, datos.length - inicio);
            byte[] bloque = new byte[largo];
            System.arraycopy(datos, inicio, bloque, 0, largo);
            BigInteger m = new BigInteger(1, bloque);                  // 1 = positivo
            BigInteger c = cifrarNumero(m, k);
            escribirFijo(c, salida, i * tx, tx);
            avance(hechos, bloques, progreso);
        });
        return salida;
    }

    /**
     * Descifra. Necesita la longitud original para saber cuántos bytes
     * tenía el último bloque (puede ser más corto que los demás).
     */
    public static byte[] descifrar(byte[] cifrado, int longitudOriginal, Llaves k, DoubleConsumer progreso) {
        if (!k.esPrivada()) throw new IllegalArgumentException("Para descifrar se necesita la llave PRIVADA.");
        int tc = tamBloqueClaro(k), tx = tamBloqueCifrado(k);
        if (cifrado.length % tx != 0)
            throw new IllegalArgumentException("El tamaño de los datos no corresponde a esta llave RSA.");
        int bloques = cifrado.length / tx;
        byte[] salida = new byte[longitudOriginal];
        AtomicInteger hechos = new AtomicInteger();

        IntStream.range(0, bloques).parallel().forEach(i -> {
            byte[] bloque = new byte[tx];
            System.arraycopy(cifrado, i * tx, bloque, 0, tx);
            BigInteger c = new BigInteger(1, bloque);
            if (c.compareTo(k.n()) >= 0)
                throw new IllegalArgumentException("Bloque mayor que n: la llave no corresponde.");
            BigInteger m = descifrarNumero(c, k);
            int inicio = i * tc;
            int largo = Math.min(tc, longitudOriginal - inicio);
            if (largo <= 0) return;
            if (m.bitLength() > largo * 8)
                throw new IllegalArgumentException("Llave incorrecta: el bloque descifrado no cabe.");
            escribirFijo(m, salida, inicio, largo);
            avance(hechos, bloques, progreso);
        });
        return salida;
    }

    /** Escribe el número en exactamente "largo" bytes (con ceros a la izquierda). */
    private static void escribirFijo(BigInteger x, byte[] destino, int pos, int largo) {
        byte[] b = x.toByteArray();                   // puede traer un 0 de signo al inicio
        int copiar = Math.min(b.length, largo);
        System.arraycopy(b, b.length - copiar, destino, pos + largo - copiar, copiar);
    }

    private static void avance(AtomicInteger hechos, int total, DoubleConsumer progreso) {
        int h = hechos.incrementAndGet();
        if (progreso != null && (h % 512 == 0 || h == total)) progreso.accept((double) h / total);
    }
}
