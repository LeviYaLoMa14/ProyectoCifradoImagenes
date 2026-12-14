import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * =====================================================================
 *  Aritmetica.java - fundamentos matemáticos vistos en el semestre
 * ---------------------------------------------------------------------
 *  - Algoritmo de Euclides (AE)            -> mcd(a, b)
 *  - Algoritmo de Euclides Extendido (AEE) -> a*x + b*y = mcd(a, b)
 *  - Inverso multiplicativo modular        -> a * a^-1 ≡ 1 (mod m)
 *
 *
 *  - Prueba de primalidad Miller-Rabin     -> para validar llaves RSA
 *
 *  Se usan en Hill (inverso del determinante mod 256) y en RSA
 *  (d = e^-1 mod φ(n), coeficiente del Teorema Chino del Residuo).
 * =====================================================================
 */
public final class Aritmetica {

    private Aritmetica() { }

    // ------------------------------------------------------------------
    //  Versiones con enteros (para Hill, módulo 256)
    // ------------------------------------------------------------------

    /** Módulo siempre positivo: en Java -3 % 256 = -3, aquí da 253. */
    public static int mod(long a, int m) {
        long r = a % m;
        return (int) (r < 0 ? r + m : r);
    }

    /** Algoritmo de Euclides: mcd(a, b) = mcd(b, a mod b) hasta que el residuo sea 0. */
    public static long mcd(long a, long b) {
        a = Math.abs(a);
        b = Math.abs(b);
        while (b != 0) {
            long residuo = a % b;
            a = b;
            b = residuo;
        }
        return a;
    }

    /**
     * Algoritmo de Euclides Extendido (versión iterativa).
     * Regresa {mcd, x, y} tales que a*x + b*y = mcd(a, b).
     */
    public static long[] aee(long a, long b) {
        long r0 = a, r1 = b;   // residuos
        long x0 = 1, x1 = 0;   // coeficientes de a
        long y0 = 0, y1 = 1;   // coeficientes de b
        while (r1 != 0) {
            long q = r0 / r1;
            long r2 = r0 - q * r1;  r0 = r1;  r1 = r2;
            long x2 = x0 - q * x1;  x0 = x1;  x1 = x2;
            long y2 = y0 - q * y1;  y0 = y1;  y1 = y2;
        }
        return new long[]{r0, x0, y0};
    }

    /**
     * Inverso multiplicativo de a módulo m usando el AEE.
     * Existe solo si mcd(a, m) = 1; si no, lanza una excepción.
     */
    public static int inversoModular(long a, int m) {
        long[] r = aee(mod(a, m), m);
        if (r[0] != 1) {
            throw new ArithmeticException(a + " no tiene inverso módulo " + m
                    + " (mcd = " + r[0] + ")");
        }
        return mod(r[1], m);
    }

    // ------------------------------------------------------------------
    //  Versiones con BigInteger (para RSA, números de cientos de dígitos)
    // ------------------------------------------------------------------

    /** Euclides con BigInteger. */
    public static BigInteger mcd(BigInteger a, BigInteger b) {
        a = a.abs();
        b = b.abs();
        while (b.signum() != 0) {
            BigInteger residuo = a.mod(b);
            a = b;
            b = residuo;
        }
        return a;
    }

    /** AEE con BigInteger: regresa {mcd, x, y} con a*x + b*y = mcd. */
    public static BigInteger[] aee(BigInteger a, BigInteger b) {
        BigInteger r0 = a, r1 = b;
        BigInteger x0 = BigInteger.ONE, x1 = BigInteger.ZERO;
        BigInteger y0 = BigInteger.ZERO, y1 = BigInteger.ONE;
        while (r1.signum() != 0) {
            BigInteger q = r0.divide(r1);
            BigInteger r2 = r0.subtract(q.multiply(r1));  r0 = r1;  r1 = r2;
            BigInteger x2 = x0.subtract(q.multiply(x1));  x0 = x1;  x1 = x2;
            BigInteger y2 = y0.subtract(q.multiply(y1));  y0 = y1;  y1 = y2;
        }
        return new BigInteger[]{r0, x0, y0};
    }

    /** Inverso modular con BigInteger usando nuestro AEE. */
    public static BigInteger inversoModular(BigInteger a, BigInteger m) {
        BigInteger[] r = aee(a.mod(m), m);
        if (!r[0].equals(BigInteger.ONE)) {
            throw new ArithmeticException("No existe inverso: mcd = " + r[0]);
        }
        return r[1].mod(m);
    }

    /**
     * Prueba de primalidad de Miller-Rabin.
     * Escribe n - 1 = 2^s * d (d impar) y, para varias bases a aleatorias,
     * verifica a^d ≡ 1 o a^(2^r * d) ≡ -1 (mod n) para algún r < s.
     * Si alguna base falla, n es compuesto con certeza; si todas pasan,
     * n es primo con probabilidad de error menor a 4^-rondas.
     */
    public static boolean esProbablePrimo(BigInteger n, int rondas) {
        BigInteger dos = BigInteger.TWO;
        if (n.compareTo(dos) < 0) return false;
        if (n.equals(dos) || n.equals(BigInteger.valueOf(3))) return true;
        if (!n.testBit(0)) return false;                       // par

        BigInteger nMenos1 = n.subtract(BigInteger.ONE);
        int s = nMenos1.getLowestSetBit();                     // potencia de 2
        BigInteger d = nMenos1.shiftRight(s);                  // parte impar

        SecureRandom aleatorio = new SecureRandom();
        for (int i = 0; i < rondas; i++) {
            BigInteger a;                                      // base en [2, n-2]
            do {
                a = new BigInteger(n.bitLength(), aleatorio);
            } while (a.compareTo(dos) < 0 || a.compareTo(nMenos1) >= 0);

            BigInteger x = a.modPow(d, n);
            if (x.equals(BigInteger.ONE) || x.equals(nMenos1)) continue;

            boolean pasa = false;
            for (int r = 1; r < s; r++) {
                x = x.modPow(dos, n);
                if (x.equals(nMenos1)) { pasa = true; break; }
            }
            if (!pasa) return false;                           // testigo: compuesto
        }
        return true;
    }
}
