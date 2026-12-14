import java.util.function.DoubleConsumer;

/**
 * =====================================================================
 *  ModoOperacion.java - base común de ECB, CBC y CFB
 * ---------------------------------------------------------------------
 *  Un modo de operación decide CÓMO se aplica un cifrador de bloque a
 *  datos de cualquier longitud. Todos los modos son implementación
 *  propia y funcionan con cualquier CifradorBloque (Hill, DES o AES).
 * =====================================================================
 */
public abstract class ModoOperacion {

    protected final CifradorBloque cifrador;
    private DoubleConsumer progreso = p -> { };   // por defecto no reporta nada

    protected ModoOperacion(CifradorBloque cifrador) {
        this.cifrador = cifrador;
    }

    public abstract String getNombre();

    /** ECB no usa IV; CBC y CFB sí. */
    public abstract boolean usaIV();

    public abstract byte[] cifrar(byte[] datos, byte[] iv);

    public abstract byte[] descifrar(byte[] datos, byte[] iv);

    /** Permite a la interfaz mostrar una barra de progreso (valor 0.0 a 1.0). */
    public void setProgreso(DoubleConsumer progreso) {
        this.progreso = (progreso != null) ? progreso : p -> { };   // null = no reportar
    }

    /** Reporta el avance cada 8192 bloques (reportar en cada uno haría lento el ciclo). */
    protected void reportar(long bloque, long totalBloques) {
        if (bloque % 8192 == 0 || bloque == totalBloques) {
            progreso.accept(totalBloques == 0 ? 1.0 : (double) bloque / totalBloques);
        }
    }

    protected void validarIV(byte[] iv) {
        int n = cifrador.getTamBloque();
        if (iv == null || iv.length != n)
            throw new IllegalArgumentException("El IV debe medir " + n + " bytes (un bloque).");
    }

    /** XOR byte a byte de los primeros "longitud" bytes. (A ⊕ B) ⊕ B = A. */
    protected static byte[] xor(byte[] a, byte[] b, int longitud) {
        byte[] r = new byte[longitud];
        for (int i = 0; i < longitud; i++) r[i] = (byte) (a[i] ^ b[i]);
        return r;
    }

    /** Fábrica: crea el modo a partir de su nombre. */
    public static ModoOperacion crear(String nombre, CifradorBloque cifrador) {
        return switch (nombre) {
            case "ECB" -> new ModoECB(cifrador);
            case "CBC" -> new ModoCBC(cifrador);
            case "CFB" -> new ModoCFB(cifrador);
            default -> throw new IllegalArgumentException("Modo desconocido: " + nombre);
        };
    }
}
