import java.util.Random;

/**
 * =====================================================================
 *  MatrizMod.java - álgebra de matrices módulo m (para el cifrado Hill)
 * ---------------------------------------------------------------------
 *  - Determinante (desarrollo por cofactores)
 *  - Matriz adjunta (transpuesta de la matriz de cofactores)
 *  - Inversa: K^-1 = det(K)^-1 · adj(K)  (mod m)
 *
 *  Una matriz es invertible módulo m si mcd(det(K), m) = 1.
 *  Con m = 256 = 2^8 eso equivale a que det(K) sea IMPAR.
 * =====================================================================
 */
public final class MatrizMod {

    private MatrizMod() { }

    /** Determinante módulo m por desarrollo de cofactores sobre la fila 0. */
    public static int determinante(int[][] a, int m) {
        int n = a.length;
        if (n == 1) return Aritmetica.mod(a[0][0], m);
        if (n == 2) return Aritmetica.mod((long) a[0][0] * a[1][1] - (long) a[0][1] * a[1][0], m);

        long suma = 0;
        for (int j = 0; j < n; j++) {
            int signo = (j % 2 == 0) ? 1 : -1;                     // (-1)^(0+j)
            suma += (long) signo * a[0][j] * determinante(menor(a, 0, j), m);
            suma = Aritmetica.mod(suma, m);                        // evita desbordes
        }
        return (int) suma;
    }

    /** Matriz que resulta de quitar la fila f y la columna c. */
    public static int[][] menor(int[][] a, int f, int c) {
        int n = a.length;
        int[][] r = new int[n - 1][n - 1];
        for (int i = 0, ri = 0; i < n; i++) {
            if (i == f) continue;
            for (int j = 0, rj = 0; j < n; j++) {
                if (j == c) continue;
                r[ri][rj++] = a[i][j];
            }
            ri++;
        }
        return r;
    }

    /** Adjunta: adj(K)[i][j] = (-1)^(i+j) · det(menor(K, j, i))  (ya transpuesta). */
    public static int[][] adjunta(int[][] a, int m) {
        int n = a.length;
        int[][] adj = new int[n][n];
        if (n == 1) { adj[0][0] = 1; return adj; }
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                int signo = ((i + j) % 2 == 0) ? 1 : -1;
                adj[j][i] = Aritmetica.mod((long) signo * determinante(menor(a, i, j), m), m);
            }
        }
        return adj;
    }

    /** Inversa módulo m. Lanza ArithmeticException si no existe. */
    public static int[][] inversa(int[][] a, int m) {
        int det = determinante(a, m);
        int detInv = Aritmetica.inversoModular(det, m);          // nuestro AEE
        int[][] adj = adjunta(a, m);
        int n = a.length;
        int[][] inv = new int[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++)
                inv[i][j] = Aritmetica.mod((long) detInv * adj[i][j], m);
        return inv;
    }

    /** Producto de matrices módulo m. */
    public static int[][] multiplicar(int[][] a, int[][] b, int m) {
        int n = a.length, p = b[0].length, k = b.length;
        int[][] r = new int[n][p];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < p; j++) {
                long s = 0;
                for (int t = 0; t < k; t++) s += (long) a[i][t] * b[t][j];
                r[i][j] = Aritmetica.mod(s, m);
            }
        return r;
    }

    public static boolean esIdentidad(int[][] a) {
        for (int i = 0; i < a.length; i++)
            for (int j = 0; j < a.length; j++)
                if (a[i][j] != (i == j ? 1 : 0)) return false;
        return true;
    }

    /** Genera una matriz n×n aleatoria invertible módulo m (reintenta hasta lograrlo). */
    public static int[][] aleatoriaInvertible(int n, int m, Random aleatorio) {
        while (true) {
            int[][] k = new int[n][n];
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++)
                    k[i][j] = aleatorio.nextInt(m);
            if (Aritmetica.mcd(determinante(k, m), m) == 1) return k;
        }
    }

    /** Texto con la matriz alineada, para mostrarla en la interfaz. */
    public static String aTexto(int[][] a) {
        StringBuilder sb = new StringBuilder();
        for (int[] fila : a) {
            sb.append("  [");
            for (int j = 0; j < fila.length; j++) sb.append(String.format("%4d", fila[j]));
            sb.append(" ]\n");
        }
        return sb.toString();
    }
}
