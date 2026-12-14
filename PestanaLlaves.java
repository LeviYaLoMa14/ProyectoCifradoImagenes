import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.math.BigInteger;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;

/**
 * Módulo 3: generación y validación de llaves.
 * Una tarjeta por algoritmo; todas permiten generar, validar, guardar y cargar.
 */
public class PestanaLlaves extends JPanel implements AppCifradorImagenes.Modulo {

    private static final HexFormat HEX = HexFormat.of();

    private final AppCifradorImagenes app;
    private final JComboBox<String> comboAlg = new JComboBox<>(new String[]{"Hill", "DES", "AES", "RSA"});
    private final CardLayout tarjetas = new CardLayout();
    private final JPanel panelTarjetas = new JPanel(tarjetas);
    private final JTextArea resultado = AppCifradorImagenes.areaTexto(12, 60);
    private boolean actualizando = false;

    // AES
    private final JComboBox<Integer> tamAES = new JComboBox<>(new Integer[]{128, 192, 256});
    private final JTextField hexAES = new JTextField(66);
    // DES
    private final JTextField hexDES = new JTextField(20);
    // Hill
    private final JSpinner tamHill = new JSpinner(new SpinnerNumberModel(3, 2, 8, 1));
    private final DefaultTableModel modeloHill = new DefaultTableModel();
    // RSA
    private final JComboBox<String> bitsRSA = new JComboBox<>(
            new String[]{"512 (solo demostración)", "1024", "2048 (recomendado)", "3072"});
    private final JTextArea valoresRSA = AppCifradorImagenes.areaTexto(12, 60);

    PestanaLlaves(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        comboAlg.addActionListener(e -> {
            if (actualizando) return;
            app.estado.algoritmo = MotorCifrado.ALGORITMOS[comboAlg.getSelectedIndex()];
            app.refrescarTodo();
        });
        add(AppCifradorImagenes.fila(new JLabel("Algoritmo:"), comboAlg,
                new JLabel("   (cambia también la configuración)")), BorderLayout.NORTH);

        panelTarjetas.add(tarjetaHill(), "HILL");
        panelTarjetas.add(tarjetaDES(), "DES");
        panelTarjetas.add(tarjetaAES(), "AES");
        panelTarjetas.add(tarjetaRSA(), "RSA");

        JScrollPane scrollRes = new JScrollPane(resultado);
        scrollRes.setBorder(BorderFactory.createTitledBorder("Resultado de la validación"));
        JSplitPane centro = new JSplitPane(JSplitPane.VERTICAL_SPLIT, panelTarjetas, scrollRes);
        centro.setResizeWeight(0.55);
        add(centro, BorderLayout.CENTER);

        tamAES.setSelectedIndex(0);
        bitsRSA.setSelectedIndex(2);
        valoresRSA.setLineWrap(true);           // los números de RSA tienen cientos de dígitos
        redimensionarHill(3);
    }

    // ==================================================================
    //  AES
    // ==================================================================

    private JPanel tarjetaAES() {
        hexAES.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createTitledBorder("Llave AES (hexadecimal)"));
        p.add(AppCifradorImagenes.fila(new JLabel("Tamaño:"), tamAES, new JLabel("bits")));
        p.add(AppCifradorImagenes.fila(new JLabel("Llave:"), hexAES));
        p.add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Generar aleatoria", () -> {
                    aplicarAES(GestorLlaves.generarAES((Integer) tamAES.getSelectedItem()), "generada (SecureRandom)");
                }),
                AppCifradorImagenes.boton("Derivar de contraseña...", () -> {
                    String c = pedirContrasena();
                    if (c != null) aplicarAES(GestorLlaves.derivarDeContrasena(c, (Integer) tamAES.getSelectedItem() / 8),
                            "derivada de contraseña con SHA-256");
                }),
                AppCifradorImagenes.boton("Usar la llave escrita", () -> {
                    byte[] k = leerHex(hexAES.getText());
                    if (k != null) aplicarAES(k, "escrita a mano");
                }),
                AppCifradorImagenes.boton("Validar", () -> mostrar("AES", GestorLlaves.validarAES(app.estado.llavero.aes))),
                AppCifradorImagenes.boton("Guardar...", () -> guardarSimetrica("AES", app.estado.llavero.aes)),
                AppCifradorImagenes.boton("Cargar...", this::cargar)));
        return envolver(p);
    }

    private void aplicarAES(byte[] k, String origen) {
        List<String> v = GestorLlaves.validarAES(k);
        mostrar("AES", v);
        if (!GestorLlaves.sinErrores(v)) return;
        app.estado.llavero.aes = k;
        app.log("Llave AES-" + k.length * 8 + " " + origen + ": " + HEX.formatHex(k));
        app.refrescarTodo();
    }

    // ==================================================================
    //  DES
    // ==================================================================

    private JPanel tarjetaDES() {
        hexDES.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createTitledBorder("Llave DES (8 bytes en hexadecimal)"));
        p.add(AppCifradorImagenes.fila(new JLabel("Llave:"), hexDES,
                new JLabel("  64 bits = 56 efectivos + 8 de paridad (bit menos significativo de cada byte)")));
        p.add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Generar aleatoria", () -> aplicarDES(GestorLlaves.generarDES(), "generada (SecureRandom)")),
                AppCifradorImagenes.boton("Derivar de contraseña...", () -> {
                    String c = pedirContrasena();
                    if (c == null) return;
                    byte[] k = GestorLlaves.derivarDeContrasena(c, 8);
                    GestorLlaves.ajustarParidad(k);
                    aplicarDES(k, "derivada de contraseña con SHA-256");
                }),
                AppCifradorImagenes.boton("Ajustar paridad", () -> {
                    byte[] k = leerHex(hexDES.getText());
                    if (k == null) return;
                    GestorLlaves.ajustarParidad(k);
                    hexDES.setText(HEX.formatHex(k));
                    app.log("Paridad DES ajustada: " + HEX.formatHex(k));
                }),
                AppCifradorImagenes.boton("Usar la llave escrita", () -> {
                    byte[] k = leerHex(hexDES.getText());
                    if (k != null) aplicarDES(k, "escrita a mano");
                }),
                AppCifradorImagenes.boton("Validar", () -> mostrar("DES", GestorLlaves.validarDES(app.estado.llavero.des))),
                AppCifradorImagenes.boton("Guardar...", () -> guardarSimetrica("DES", app.estado.llavero.des)),
                AppCifradorImagenes.boton("Cargar...", this::cargar)));
        return envolver(p);
    }

    private void aplicarDES(byte[] k, String origen) {
        List<String> v = GestorLlaves.validarDES(k);
        mostrar("DES", v);
        if (!GestorLlaves.sinErrores(v)) return;
        app.estado.llavero.des = k;
        app.log("Llave DES " + origen + ": " + HEX.formatHex(k));
        app.refrescarTodo();
    }

    // ==================================================================
    //  Hill
    // ==================================================================

    private JPanel tarjetaHill() {
        JTable tabla = new JTable(modeloHill);
        tabla.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 14));
        tabla.setRowHeight(24);
        tabla.setTableHeader(null);
        tamHill.addChangeListener(e -> {
            int n = (Integer) tamHill.getValue();
            if (n != modeloHill.getRowCount()) redimensionarHill(n);
        });
        JPanel p = new JPanel(new BorderLayout(6, 6));
        p.setBorder(BorderFactory.createTitledBorder("Llave Hill: matriz K de n×n con entradas 0..255 y det(K) impar"));
        p.add(AppCifradorImagenes.fila(new JLabel("n (tamaño de bloque en bytes):"), tamHill), BorderLayout.NORTH);
        JScrollPane st = new JScrollPane(tabla);
        st.setPreferredSize(new Dimension(420, 220));
        JPanel centro = new JPanel(new FlowLayout(FlowLayout.LEFT));
        centro.add(st);
        p.add(centro, BorderLayout.CENTER);
        p.add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Generar aleatoria", () -> {
                    int[][] k = GestorLlaves.generarHill((Integer) tamHill.getValue());
                    ponerMatriz(k);
                    aplicarHill(k, "generada (aleatoria e invertible)");
                }),
                AppCifradorImagenes.boton("Usar la matriz de la tabla", () -> {
                    int[][] k = leerMatriz();
                    if (k != null) aplicarHill(k, "escrita a mano");
                }),
                AppCifradorImagenes.boton("Validar", () -> mostrar("Hill", GestorLlaves.validarHill(app.estado.llavero.hill))),
                AppCifradorImagenes.boton("Guardar...", () -> {
                    if (sinLlave(app.estado.llavero.hill)) return;
                    File f = app.elegirGuardar("Guardar llave Hill", "llave_hill.llave", "llave");
                    if (f != null) guardarCon(() -> GestorLlaves.guardarHill(f, app.estado.llavero.hill), f);
                }),
                AppCifradorImagenes.boton("Cargar...", this::cargar)), BorderLayout.SOUTH);
        return p;
    }

    private void redimensionarHill(int n) {
        modeloHill.setRowCount(0);
        modeloHill.setColumnCount(n);
        for (int i = 0; i < n; i++) {
            Object[] fila = new Object[n];
            for (int j = 0; j < n; j++) fila[j] = (i == j) ? 1 : 0;   // identidad como punto de partida
            modeloHill.addRow(fila);
        }
    }

    private void ponerMatriz(int[][] k) {
        actualizando = true;
        tamHill.setValue(k.length);
        actualizando = false;
        redimensionarHill(k.length);
        for (int i = 0; i < k.length; i++)
            for (int j = 0; j < k.length; j++) modeloHill.setValueAt(k[i][j], i, j);
    }

    private int[][] leerMatriz() {
        int n = modeloHill.getRowCount();
        int[][] k = new int[n][n];
        try {
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++)
                    k[i][j] = Integer.parseInt(String.valueOf(modeloHill.getValueAt(i, j)).trim());
            return k;
        } catch (NumberFormatException e) {
            app.error("Todas las celdas de la matriz deben ser números enteros entre 0 y 255.");
            return null;
        }
    }

    private void aplicarHill(int[][] k, String origen) {
        List<String> v = GestorLlaves.validarHill(k);
        mostrar("Hill", v);
        if (!GestorLlaves.sinErrores(v)) return;
        app.estado.llavero.hill = k;
        app.log("Llave Hill " + k.length + "x" + k.length + " " + origen + ":\n" + MatrizMod.aTexto(k).stripTrailing());
        app.refrescarTodo();
    }

    // ==================================================================
    //  RSA
    // ==================================================================

    private JPanel tarjetaRSA() {
        JPanel p = new JPanel(new BorderLayout(6, 6));
        p.setBorder(BorderFactory.createTitledBorder("Llaves RSA: pública (n, e) y privada (n, d, p, q)"));
        p.add(AppCifradorImagenes.fila(new JLabel("Tamaño de n:"), bitsRSA, new JLabel("bits")), BorderLayout.NORTH);
        p.add(new JScrollPane(valoresRSA), BorderLayout.CENTER);
        p.add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Generar par de llaves", this::generarRSA),
                AppCifradorImagenes.boton("Validar", () -> {
                    if (sinLlave(app.estado.llavero.rsa)) return;
                    mostrar("RSA", RSA.validar(app.estado.llavero.rsa));
                }),
                AppCifradorImagenes.boton("Guardar pública...", () -> guardarRSA(false)),
                AppCifradorImagenes.boton("Guardar privada...", () -> guardarRSA(true)),
                AppCifradorImagenes.boton("Cargar...", this::cargar)), BorderLayout.SOUTH);
        return p;
    }

    private void generarRSA() {
        int bits = Integer.parseInt(((String) bitsRSA.getSelectedItem()).split(" ")[0]);
        app.enSegundoPlano("Generando llaves RSA-" + bits, p -> {
            RSA.Llaves k = RSA.generar(bits);
            return new Object[]{k, RSA.validar(k)};
        }, r -> {
            RSA.Llaves k = (RSA.Llaves) r[0];
            @SuppressWarnings("unchecked") List<String> v = (List<String>) r[1];
            app.estado.llavero.rsa = k;
            mostrar("RSA", v);
            app.log("Llaves RSA-" + bits + " generadas. e = " + k.e() + ", n tiene "
                    + k.n().toString().length() + " dígitos decimales.");
        });
    }

    private void guardarRSA(boolean privada) {
        RSA.Llaves k = app.estado.llavero.rsa;
        if (sinLlave(k)) return;
        if (privada && !k.esPrivada()) { app.error("Solo tienes la llave pública cargada."); return; }
        String nombre = privada ? "rsa_privada.llave" : "rsa_publica.llave";
        File f = app.elegirGuardar("Guardar llave RSA " + (privada ? "privada" : "pública"), nombre, "llave");
        if (f != null) guardarCon(() -> GestorLlaves.guardarRSA(f, k, privada), f);
    }

    private String textoRSA(RSA.Llaves k) {
        StringBuilder sb = new StringBuilder();
        sb.append("Tamaño de n: ").append(k.bits()).append(" bits\n");
        sb.append("Bloque claro: ").append(RSA.tamBloqueClaro(k)).append(" bytes   Bloque cifrado: ")
          .append(RSA.tamBloqueCifrado(k)).append(" bytes\n\n");
        sb.append("e = ").append(k.e()).append("\n\n");
        sb.append("n = ").append(k.n()).append("\n\n");
        if (k.esPrivada()) {
            BigInteger phi = k.p().subtract(BigInteger.ONE).multiply(k.q().subtract(BigInteger.ONE));
            sb.append("p = ").append(k.p()).append("\n\n");
            sb.append("q = ").append(k.q()).append("\n\n");
            sb.append("φ(n) = (p-1)(q-1) = ").append(phi).append("\n\n");
            sb.append("d = e⁻¹ mod φ(n) = ").append(k.d()).append('\n');
        } else {
            sb.append("(Solo llave pública: permite cifrar pero no descifrar.)\n");
        }
        return sb.toString();
    }

    // ==================================================================
    //  Cargar y guardar
    // ==================================================================

    private void cargar() {
        File f = app.elegirAbrir("Cargar llave", "Llaves (.llave)", "llave");
        if (f == null) return;
        try {
            Properties p = GestorLlaves.cargar(f);
            String tipo = p.getProperty("tipo");
            switch (tipo) {
                case "AES" -> { app.estado.algoritmo = "AES"; aplicarAES(GestorLlaves.leerSimetrica(p), "cargada de " + f.getName()); }
                case "DES" -> { app.estado.algoritmo = "DES"; aplicarDES(GestorLlaves.leerSimetrica(p), "cargada de " + f.getName()); }
                case "HILL" -> {
                    app.estado.algoritmo = "HILL";
                    int[][] k = GestorLlaves.leerHill(p);
                    ponerMatriz(k);
                    aplicarHill(k, "cargada de " + f.getName());
                }
                case "RSA-PUBLICA", "RSA-PRIVADA" -> {
                    app.estado.algoritmo = "RSA";
                    RSA.Llaves k = GestorLlaves.leerRSA(p);
                    List<String> v = RSA.validar(k);
                    mostrar("RSA", v);
                    if (RSA.esValida(k)) {
                        app.estado.llavero.rsa = k;
                        app.log("Llave " + tipo + " (" + k.bits() + " bits) cargada de " + f.getName());
                    }
                }
                default -> throw new IllegalArgumentException("Tipo de llave desconocido: " + tipo);
            }
            app.refrescarTodo();
        } catch (Exception e) {
            app.error("No se pudo cargar la llave: " + e.getMessage());
        }
    }

    private void guardarSimetrica(String alg, byte[] k) {
        if (sinLlave(k)) return;
        File f = app.elegirGuardar("Guardar llave " + alg, "llave_" + alg.toLowerCase() + ".llave", "llave");
        if (f != null) guardarCon(() -> GestorLlaves.guardarSimetrica(f, alg, k), f);
    }

    private interface AccionArchivo { void hacer() throws Exception; }

    private void guardarCon(AccionArchivo accion, File f) {
        try {
            accion.hacer();
            app.log("Llave guardada en " + f.getAbsolutePath());
        } catch (Exception e) {
            app.error("No se pudo guardar: " + e.getMessage());
        }
    }

    // ==================================================================
    //  Utilidades
    // ==================================================================

    private boolean sinLlave(Object k) {
        if (k != null) return false;
        app.error("Primero genera o carga una llave.");
        return true;
    }

    private String pedirContrasena() {
        JPasswordField campo = new JPasswordField(20);
        int r = JOptionPane.showConfirmDialog(this, new Object[]{"Contraseña:", campo},
                "Derivar llave de contraseña (SHA-256)", JOptionPane.OK_CANCEL_OPTION);
        if (r != JOptionPane.OK_OPTION) return null;
        String c = new String(campo.getPassword());
        if (c.isEmpty()) { app.error("La contraseña no puede estar vacía."); return null; }
        return c;
    }

    private byte[] leerHex(String texto) {
        try {
            return HEX.parseHex(texto.trim().replace(" ", ""));
        } catch (IllegalArgumentException e) {
            app.error("La llave debe estar en hexadecimal (0-9, a-f) con un número par de dígitos.");
            return null;
        }
    }

    private void mostrar(String alg, List<String> validacion) {
        boolean ok = GestorLlaves.sinErrores(validacion);
        resultado.setText("Validación de la llave " + alg + ": " + (ok ? "VÁLIDA" : "NO VÁLIDA") + "\n\n"
                + String.join("\n", validacion));
        resultado.setCaretPosition(0);
        if (!ok) app.log("La llave " + alg + " no es válida (ver resultado de la validación).");
    }

    private static JPanel envolver(JPanel p) {
        JPanel e = new JPanel(new BorderLayout());
        e.add(p, BorderLayout.NORTH);
        return e;
    }

    @Override
    public void refrescar() {
        String alg = app.estado.algoritmo;
        actualizando = true;
        comboAlg.setSelectedIndex(java.util.Arrays.asList(MotorCifrado.ALGORITMOS).indexOf(alg));
        actualizando = false;
        tarjetas.show(panelTarjetas, alg);

        MotorCifrado.Llavero ll = app.estado.llavero;
        if (ll.aes != null && !hexAES.isFocusOwner()) {
            hexAES.setText(HEX.formatHex(ll.aes));
            tamAES.setSelectedItem(ll.aes.length * 8);
        }
        if (ll.des != null && !hexDES.isFocusOwner()) hexDES.setText(HEX.formatHex(ll.des));
        valoresRSA.setText(ll.rsa == null ? "Genera un par de llaves o carga una desde archivo." : textoRSA(ll.rsa));
        valoresRSA.setCaretPosition(0);
    }
}
