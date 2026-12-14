/*
 * =====================================================================
 *  AppCifradorImagenes.java - programa principal (Java 21, Swing)
 * ---------------------------------------------------------------------
 *  Cifrado y descifrado de imágenes con Hill, DES, AES y RSA, y los
 *  modos de operación ECB, CBC y CFB (implementados por nosotros).
 *
 *  Módulos (una pestaña cada uno):
 *    1. Carga de imagen         4. Cifrado y descifrado
 *    2. Configuración           5. Validación (SHA-256)
 *    3. Generación de llaves    6. Comparativa de modos
 *
 *  Compilar:  javac *.java
 *  Ejecutar:  java AppCifradorImagenes
 * =====================================================================
 */

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.DoubleConsumer;
import java.util.function.Function;

public class AppCifradorImagenes extends JFrame {

    /** Cada pestaña se vuelve a dibujar cuando cambia el estado compartido. */
    interface Modulo {
        void refrescar();
    }

    final Estado estado = new Estado();
    private final List<Modulo> modulos = new ArrayList<>();
    private final JTabbedPane pestanas = new JTabbedPane();
    private final JTextArea bitacora = new JTextArea(6, 80);
    private final JProgressBar barra = new JProgressBar(0, 1000);
    private final JLabel lblEstado = new JLabel("Listo.");
    private boolean ocupado = false;
    File ultimaCarpeta = new File(System.getProperty("user.home"));

    public static void main(String[] args) {
        if (Runtime.version().feature() < 21) {
            System.err.println("Este proyecto requiere Java 21 o superior. Versión actual: " + Runtime.version());
            System.exit(1);
        }
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception e) {
                // se usa el aspecto por defecto de Java
            }
            new AppCifradorImagenes().setVisible(true);
        });
    }

    AppCifradorImagenes() {
        super("Cifrado de imágenes - Hill · DES · AES · RSA  |  modos ECB · CBC · CFB");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout());

        agregar("1. Imagen", new PestanaImagen(this));
        agregar("2. Configuración", new PestanaConfiguracion(this));
        agregar("3. Llaves", new PestanaLlaves(this));
        agregar("4. Cifrar / Descifrar", new PestanaCifrado(this));
        agregar("5. Validación SHA-256", new PestanaValidacion(this));
        agregar("6. Comparativa", new PestanaComparativa(this));
        pestanas.addChangeListener(e -> refrescarTodo());

        bitacora.setEditable(false);
        bitacora.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane scrollBitacora = new JScrollPane(bitacora);
        scrollBitacora.setBorder(BorderFactory.createTitledBorder("Bitácora"));

        barra.setStringPainted(true);
        barra.setString("");
        JPanel barraEstado = new JPanel(new BorderLayout(8, 0));
        barraEstado.setBorder(BorderFactory.createEmptyBorder(2, 6, 4, 6));
        barraEstado.add(lblEstado, BorderLayout.CENTER);
        barra.setPreferredSize(new Dimension(260, 18));
        barraEstado.add(barra, BorderLayout.EAST);

        /*JSplitPane division = new JSplitPane(JSplitPane.VERTICAL_SPLIT, pestanas, scrollBitacora);
        division.setResizeWeight(0.82);
        add(division, BorderLayout.CENTER);
        */
        add(pestanas, BorderLayout.CENTER);
        add(barraEstado, BorderLayout.SOUTH);

        log("Java " + Runtime.version() + " · " + Runtime.getRuntime().availableProcessors() + " núcleos");
        log("Paso 1: selecciona una imagen en la pestaña \"1. Imagen\".");

        Dimension pantalla = Toolkit.getDefaultToolkit().getScreenSize();
        setSize((int) Math.min(1500, pantalla.width * 0.92), (int) Math.min(950, pantalla.height * 0.9));
        setLocationRelativeTo(null);
    }

    private void agregar(String titulo, JComponent modulo) {
        pestanas.addTab(titulo, modulo);
        modulos.add((Modulo) modulo);
    }

    void irAPestana(int indice) {
        pestanas.setSelectedIndex(indice);
    }

    void refrescarTodo() {
        for (Modulo m : modulos) m.refrescar();
    }

    // ------------------------------------------------------------------
    //  Bitácora y mensajes
    // ------------------------------------------------------------------

    void log(String mensaje) {
        String hora = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        for (String linea : mensaje.split("\n")) bitacora.append("[" + hora + "] " + linea + "\n");
        bitacora.setCaretPosition(bitacora.getDocument().getLength());
    }

    void error(String mensaje) {
        log("ERROR: " + mensaje);
        JOptionPane.showMessageDialog(this, mensaje, "Error", JOptionPane.ERROR_MESSAGE);
    }

    // ------------------------------------------------------------------
    //  Tareas en segundo plano (para que la ventana no se congele)
    // ------------------------------------------------------------------

    /**
     * Ejecuta "tarea" fuera del hilo de la interfaz, mostrando el progreso,
     * y al terminar llama "alTerminar" en el hilo de la interfaz.
     */
    <T> void enSegundoPlano(String descripcion, Function<DoubleConsumer, T> tarea, Consumer<T> alTerminar) {
        if (ocupado) {
            JOptionPane.showMessageDialog(this, "Espera a que termine la operación en curso.");
            return;
        }
        ocupado = true;
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        lblEstado.setText(descripcion + "...");
        barra.setValue(0);
        barra.setString("0 %");
        long inicio = System.nanoTime();

        DoubleConsumer progreso = p -> SwingUtilities.invokeLater(() -> {
            barra.setValue((int) (p * 1000));
            barra.setString(String.format("%.0f %%", p * 100));
        });

        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() {
                return tarea.apply(progreso);
            }

            @Override protected void done() {
                ocupado = false;
                setCursor(Cursor.getDefaultCursor());
                barra.setValue(1000);
                double seg = (System.nanoTime() - inicio) / 1e9;
                try {
                    T resultado = get();
                    barra.setString("100 %");
                    lblEstado.setText(descripcion + ": terminado en " + String.format("%.2f s", seg));
                    alTerminar.accept(resultado);
                } catch (Exception ex) {
                    Throwable causa = ex.getCause() != null ? ex.getCause() : ex;
                    barra.setString("error");
                    lblEstado.setText(descripcion + ": error");
                    error(causa.getMessage() != null ? causa.getMessage() : causa.toString());
                }
                refrescarTodo();
            }
        }.execute();
    }

    // ------------------------------------------------------------------
    //  Diálogos de archivos
    // ------------------------------------------------------------------

    File elegirAbrir(String titulo, String descripcion, String... extensiones) {
        JFileChooser fc = new JFileChooser(ultimaCarpeta);
        fc.setDialogTitle(titulo);
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(descripcion, extensiones));
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        ultimaCarpeta = fc.getSelectedFile().getParentFile();
        return fc.getSelectedFile();
    }

    File elegirGuardar(String titulo, String nombreSugerido, String extension) {
        JFileChooser fc = new JFileChooser(ultimaCarpeta);
        fc.setDialogTitle(titulo);
        fc.setSelectedFile(new File(ultimaCarpeta, nombreSugerido));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        File f = fc.getSelectedFile();
        if (!f.getName().toLowerCase().endsWith("." + extension)
                && !(extension.equals("png") && f.getName().toLowerCase().endsWith(".bmp"))) {
            f = new File(f.getPath() + "." + extension);
        }
        if (f.exists() && JOptionPane.showConfirmDialog(this, f.getName() + " ya existe. ¿Reemplazarlo?",
                "Confirmar", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return null;
        ultimaCarpeta = f.getParentFile();
        return f;
    }

    /** Nombre del archivo sin extensión (para sugerir nombres de salida). */
    static String base(File f) {
        return f == null ? "imagen" : f.getName().replaceFirst("\\.[^.]+$", "");
    }

    static String base(String nombre) {
        return nombre.replaceFirst("\\.[^.]+$", "");
    }

    // ------------------------------------------------------------------
    //  Utilidades de componentes
    // ------------------------------------------------------------------

    static JTextArea areaTexto(int filas, int columnas) {
        JTextArea a = new JTextArea(filas, columnas);
        a.setEditable(false);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setMargin(new Insets(6, 6, 6, 6));
        return a;
    }

    static JPanel fila(Component... componentes) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        for (Component c : componentes) p.add(c);
        return p;
    }

    static JButton boton(String texto, Runnable accion) {
        JButton b = new JButton(texto);
        b.addActionListener(e -> accion.run());
        return b;
    }

    static String miles(long n) {
        return String.format("%,d", n);
    }
}
