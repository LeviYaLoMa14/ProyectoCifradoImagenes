/**
 *  CifradorHill.java - cifrado de Hill sobre bytes (módulo 256)
 *
 *  El bloque es un vector de n bytes P = (p_0, ..., p_(n-1)).
 *  La llave es una matriz K de n×n con entradas en [0, 255].
 *
 *      Cifrar:     C = K · P      (mod 256)
 *      Descifrar:  P = K^-1 · C   (mod 256)
 *
 *  Se trabaja módulo 256 
 *  K es invertible módulo 256  <=>  mcd(det K, 256) = 1  <=>  det K impar.
 */
public class CifradorHill implements CifradorBloque {

    public static final int MODULO = 256;

    private final int[][] llave;     // K
    private final int[][] inversa;   // K^-1 (mod 256)
    private final int n;             // tamaño de bloque en bytes

    public CifradorHill(int[][] llave) {
        String error = validar(llave);
        if (error != null) throw new IllegalArgumentException(error);
        this.n = llave.length;
        this.llave = copiar(llave);
        this.inversa = MatrizMod.inversa(llave, MODULO);
    }

    /** Regresa null si la matriz sirve como llave, o el motivo si no. */
    public static String validar(int[][] k) {
        if (k == null || k.length < 2) return "La matriz debe ser de al menos 2x2.";
        for (int[] fila : k) {
            if (fila.length != k.length) return "La matriz debe ser cuadrada.";
            for (int v : fila)
                if (v < 0 || v >= MODULO) return "Cada entrada debe estar entre 0 y 255.";
        }
        int det = MatrizMod.determinante(k, MODULO);
        if (Aritmetica.mcd(det, MODULO) != 1) {
            return "det(K) mod 256 = " + det + " es par: mcd(" + det + ", 256) ≠ 1, "
                 + "la matriz no es invertible y no se podría descifrar.";
        }
        return null;
    }

    @Override public int getTamBloque() { return n; }
    @Override public String getNombre()  { return "Hill " + n + "x" + n; }

    public int[][] getLlave()   { return copiar(llave); }
    public int[][] getInversa() { return copiar(inversa); }

    @Override
    public byte[] cifrarBloque(byte[] bloque) {
        CifradorBloque.validarTamanio(bloque, n);
        return multiplicar(llave, bloque);
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) {
        CifradorBloque.validarTamanio(bloque, n);
        return multiplicar(inversa, bloque);
    }

    /** r = M · v (mod 256). "& 0xFF" convierte el byte con signo de Java a 0..255. */
    private byte[] multiplicar(int[][] m, byte[] v) {
        byte[] r = new byte[n];
        for (int i = 0; i < n; i++) {
            int suma = 0;
            for (int j = 0; j < n; j++) {
                suma += m[i][j] * (v[j] & 0xFF);
            }
            r[i] = (byte) (suma & 0xFF);   // suma mod 256 (la suma nunca es negativa)
        }
        return r;
    }

    private static int[][] copiar(int[][] a) {
        int[][] c = new int[a.length][];
        for (int i = 0; i < a.length; i++) c[i] = a[i].clone();
        return c;
    }
}
