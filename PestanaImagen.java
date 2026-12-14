import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.nio.file.Files;

/**
 * Módulo 1: carga de archivos.
 * Selecciona la imagen, la muestra y presenta sus datos: dimensiones,
 * tamaño en bytes, componentes RGB de cada píxel y la secuencia de bytes.
 */
public class PestanaImagen extends JPanel implements AppCifradorImagenes.Modulo {

    private final AppCifradorImagenes app;
    private final JTextField ruta = new JTextField("(ninguna imagen seleccionada)");
    private final PanelImagen vista = new PanelImagen("Imagen original");
    private final JTextArea info = AppCifradorImagenes.areaTexto(14, 46);
    private final JLabel pixelCursor = new JLabel("Pasa el cursor sobre la imagen para ver el RGB de cada píxel.");
    private final DefaultTableModel modeloPixeles = new DefaultTableModel(
            new String[]{"#", "x", "y", "R", "G", "B", "Hex"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    PestanaImagen(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        ruta.setEditable(false);
        JPanel arriba = new JPanel(new BorderLayout(6, 0));
        arriba.add(new JLabel("Imagen (BMP, PNG, JPG, JPEG): "), BorderLayout.WEST);
        arriba.add(ruta, BorderLayout.CENTER);
        arriba.add(AppCifradorImagenes.boton("Seleccionar imagen...", this::seleccionar), BorderLayout.EAST);
        add(arriba, BorderLayout.NORTH);

        vista.setEscuchaPixel(this::mostrarPixel);
        JPanel izquierda = new JPanel(new BorderLayout(0, 4));
        izquierda.add(vista, BorderLayout.CENTER);
        pixelCursor.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        izquierda.add(pixelCursor, BorderLayout.SOUTH);

        JTable tabla = new JTable(modeloPixeles);
        tabla.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane scrollTabla = new JScrollPane(tabla);
        scrollTabla.setBorder(BorderFactory.createTitledBorder("Componentes RGB de los primeros 32 píxeles"));
        JScrollPane scrollInfo = new JScrollPane(info);
        scrollInfo.setBorder(BorderFactory.createTitledBorder("Información de la imagen"));
        JSplitPane derecha = new JSplitPane(JSplitPane.VERTICAL_SPLIT, scrollInfo, scrollTabla);
        derecha.setResizeWeight(0.55);

        JSplitPane centro = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, izquierda, derecha);
        centro.setResizeWeight(0.6);
        add(centro, BorderLayout.CENTER);
    }

    private void seleccionar() {
        File f = app.elegirAbrir("Seleccionar imagen", "Imágenes (bmp, png, jpg, jpeg)", ImagenUtil.EXTENSIONES);
        if (f != null) cargar(f);
    }

    /** Carga la imagen en segundo plano (las imágenes grandes tardan un poco). */
    void cargar(File f) {
        app.enSegundoPlano("Leyendo " + f.getName(), p -> {
            try {
                return ImagenUtil.cargar(f);
            } catch (Exception e) {
                throw new RuntimeException(e.getMessage(), e);
            }
        }, datos -> {
            app.estado.imagen = datos;
            app.estado.cifrado = null;
            app.estado.imagenCifrada = null;
            app.estado.rgbRecuperado = null;
            app.estado.imagenRecuperada = null;
            app.estado.archivoRecuperado = null;
            ruta.setText(f.getAbsolutePath());
            app.log("Imagen cargada: " + f.getName() + " (" + datos.ancho() + "x" + datos.alto() + ", "
                    + AppCifradorImagenes.miles(datos.tamArchivo()) + " bytes)");
            app.log("Paso 2: elige algoritmo y modo en \"2. Configuración\".");
        });
    }

    private void mostrarPixel(int x, int y) {
        ImagenUtil.DatosImagen d = app.estado.imagen;
        if (d == null || x < 0) {
            pixelCursor.setText(d == null ? " " : "Pasa el cursor sobre la imagen para ver el RGB de cada píxel.");
            return;
        }
        int i = (y * d.ancho() + x) * 3;
        int r = d.rgb()[i] & 0xFF, g = d.rgb()[i + 1] & 0xFF, b = d.rgb()[i + 2] & 0xFF;
        pixelCursor.setText(String.format("Píxel (%d, %d):  R=%3d  G=%3d  B=%3d   #%02X%02X%02X   bytes [%d..%d]",
                x, y, r, g, b, r, g, b, i, i + 2));
    }

    @Override
    public void refrescar() {
        ImagenUtil.DatosImagen d = app.estado.imagen;
        if (d == null) {
            vista.setImagen(null);
            info.setText("Selecciona una imagen para ver su información.");
            modeloPixeles.setRowCount(0);
            return;
        }
        if (vista.getImagen() != d.imagen()) {
            vista.setImagen(d.imagen());
            llenarTabla(d);
            info.setText(textoInfo(d));
            info.setCaretPosition(0);
        }
    }

    private void llenarTabla(ImagenUtil.DatosImagen d) {
        modeloPixeles.setRowCount(0);
        int total = (int) Math.min(32, d.pixeles());
        for (int k = 0; k < total; k++) {
            int r = d.rgb()[k * 3] & 0xFF, g = d.rgb()[k * 3 + 1] & 0xFF, b = d.rgb()[k * 3 + 2] & 0xFF;
            modeloPixeles.addRow(new Object[]{k, k % d.ancho(), k / d.ancho(), r, g, b,
                    String.format("#%02X%02X%02X", r, g, b)});
        }
    }

    private String textoInfo(ImagenUtil.DatosImagen d) {
        StringBuilder sb = new StringBuilder();
        sb.append("Archivo:             ").append(d.archivo().getName()).append('\n');
        sb.append("Formato:             ").append(d.formato()).append('\n');
        sb.append("Dimensiones:         ").append(d.ancho()).append(" x ").append(d.alto()).append(" px\n");
        sb.append("Total de píxeles:    ").append(AppCifradorImagenes.miles(d.pixeles())).append('\n');
        sb.append("Tamaño del archivo:  ").append(AppCifradorImagenes.miles(d.tamArchivo())).append(" bytes\n");
        sb.append("Secuencia RGB:       ").append(AppCifradorImagenes.miles(d.rgb().length))
          .append(" bytes (ancho x alto x 3)\n");
        sb.append("Orden de los bytes:  R0 G0 B0 R1 G1 B1 ... fila por fila\n\n");
        int n = Math.min(48, d.rgb().length);
        byte[] primeros = java.util.Arrays.copyOf(d.rgb(), n);
        sb.append("Primeros ").append(n).append(" bytes de la secuencia (hex):\n");
        String hex = ImagenUtil.hex(primeros);
        for (int i = 0; i < hex.length(); i += 48) {
            sb.append("  ").append(hex.substring(i, Math.min(hex.length(), i + 48)).replaceAll("(..)", "$1 ")).append('\n');
        }
        sb.append("\nSHA-256 de la secuencia RGB:\n  ").append(ImagenUtil.sha256Hex(d.rgb())).append('\n');
        try {
            sb.append("SHA-256 del archivo:\n  ")
              .append(ImagenUtil.sha256Hex(Files.readAllBytes(d.archivo().toPath()))).append('\n');
        } catch (Exception e) {
            sb.append("SHA-256 del archivo: no disponible\n");
        }
        return sb.toString();
    }
}
