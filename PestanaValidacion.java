import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;

/**
 * Módulo 5: validación de resultados.
 * Aplica SHA-256 a la imagen original y a la recuperada y las compara.
 * También muestra la imagen de diferencias píxel por píxel.
 *
 * El hash se calcula sobre la secuencia de bytes RGB (los píxeles), que
 * es lo que se cifra. Los archivos pueden tener bytes distintos aunque
 * los píxeles sean idénticos (por compresión o metadatos del formato),
 * por eso también se muestran sus hashes, como dato informativo.
 */
public class PestanaValidacion extends JPanel implements AppCifradorImagenes.Modulo {

    private final AppCifradorImagenes app;
    private final PanelImagen vistaOriginal = new PanelImagen("Imagen original");
    private final PanelImagen vistaRecuperada = new PanelImagen("Imagen recuperada");
    private final PanelImagen vistaDiferencias = new PanelImagen("Diferencias (rojo = píxel distinto)");
    private final JLabel veredicto = new JLabel(" ", SwingConstants.CENTER);
    private final JTextArea detalle = AppCifradorImagenes.areaTexto(10, 90);

    // Lo que se está comparando
    private byte[] rgbOriginal, rgbRecuperada;
    private BufferedImage imgOriginal, imgRecuperada;
    private String nombreOriginal, nombreRecuperada;
    private File archivoOriginal, archivoRecuperada;
    private int ancho, alto;
    private boolean manual = false;                  // true si el usuario eligió archivos a mano
    private Object ultimaFuente;                     // para no recalcular si nada cambió

    PestanaValidacion(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Usar resultados del programa", () -> { manual = false; ultimaFuente = null; refrescar(); }),
                AppCifradorImagenes.boton("Elegir imagen original...", () -> elegir(true)),
                AppCifradorImagenes.boton("Elegir imagen recuperada...", () -> elegir(false)),
                new JLabel("   Compara cualquier par de imágenes guardadas.")), BorderLayout.NORTH);

        JPanel vistas = new JPanel(new GridLayout(1, 3, 8, 0));
        vistas.add(vistaOriginal);
        vistas.add(vistaRecuperada);
        vistas.add(vistaDiferencias);

        veredicto.setFont(veredicto.getFont().deriveFont(Font.BOLD, 18f));
        veredicto.setOpaque(true);
        veredicto.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        JPanel abajo = new JPanel(new BorderLayout(0, 6));
        abajo.add(veredicto, BorderLayout.NORTH);
        JScrollPane scroll = new JScrollPane(detalle);
        scroll.setBorder(BorderFactory.createTitledBorder("SHA-256"));
        abajo.add(scroll, BorderLayout.CENTER);

        JSplitPane centro = new JSplitPane(JSplitPane.VERTICAL_SPLIT, vistas, abajo);
        centro.setResizeWeight(0.6);
        add(centro, BorderLayout.CENTER);
    }

    private void elegir(boolean original) {
        File f = app.elegirAbrir(original ? "Imagen original" : "Imagen recuperada",
                "Imágenes (bmp, png, jpg, jpeg)", ImagenUtil.EXTENSIONES);
        if (f == null) return;
        try {
            ImagenUtil.DatosImagen d = ImagenUtil.cargar(f);
            if (!manual) {                              // al pasar a modo manual, conserva lo que ya había
                manual = true;
            }
            if (original) {
                rgbOriginal = d.rgb(); imgOriginal = d.imagen(); nombreOriginal = f.getName(); archivoOriginal = f;
            } else {
                rgbRecuperada = d.rgb(); imgRecuperada = d.imagen(); nombreRecuperada = f.getName(); archivoRecuperada = f;
            }
            ancho = d.ancho();
            alto = d.alto();
            comparar();
        } catch (Exception e) {
            app.error(e.getMessage());
        }
    }

    @Override
    public void refrescar() {
        if (manual) return;
        Estado e = app.estado;
        Object fuente = Arrays.asList(e.imagen, e.rgbRecuperado, e.archivoRecuperado);
        if (fuente.equals(ultimaFuente)) return;
        ultimaFuente = fuente;

        rgbOriginal = e.imagen == null ? null : e.imagen.rgb();
        imgOriginal = e.imagen == null ? null : e.imagen.imagen();
        nombreOriginal = e.imagen == null ? null : e.imagen.archivo().getName();
        archivoOriginal = e.imagen == null ? null : e.imagen.archivo();
        rgbRecuperada = e.rgbRecuperado;
        imgRecuperada = e.imagenRecuperada;
        nombreRecuperada = e.archivoRecuperado != null ? e.archivoRecuperado.getName()
                : (e.rgbRecuperado != null ? "(descifrada en memoria, aún sin guardar)" : null);
        archivoRecuperada = e.archivoRecuperado;
        if (e.cifrado != null) { ancho = e.cifrado.ancho(); alto = e.cifrado.alto(); }
        else if (e.imagen != null) { ancho = e.imagen.ancho(); alto = e.imagen.alto(); }
        comparar();
    }

    private void comparar() {
        vistaOriginal.setImagen(imgOriginal);
        vistaRecuperada.setImagen(imgRecuperada);
        vistaDiferencias.setImagen(null);

        byte[] hashEsperadoCif = (!manual && app.estado.cifrado != null) ? app.estado.cifrado.sha256Original() : null;
        if (rgbRecuperada == null || (rgbOriginal == null && hashEsperadoCif == null)) {
            pintarVeredicto(null, "Falta la imagen original o la recuperada (cifra y descifra en la pestaña 4).");
            detalle.setText("");
            return;
        }

        String hOrig = rgbOriginal != null ? ImagenUtil.sha256Hex(rgbOriginal) : ImagenUtil.hex(hashEsperadoCif);
        String hRec = ImagenUtil.sha256Hex(rgbRecuperada);
        boolean coincide = hOrig.equals(hRec);

        StringBuilder sb = new StringBuilder();
        sb.append("Se aplica SHA-256 a la secuencia de bytes RGB de cada imagen (lo que se cifra).\n\n");
        sb.append("Original   ").append(nombreOriginal != null ? nombreOriginal : "(hash guardado en el .cif)").append('\n');
        sb.append("  SHA-256: ").append(hOrig).append('\n');
        sb.append("Recuperada ").append(nombreRecuperada).append('\n');
        sb.append("  SHA-256: ").append(hRec).append('\n');
        sb.append("\nResultado: ").append(coincide ? "LOS HASHES SON IGUALES" : "LOS HASHES SON DIFERENTES").append('\n');

        if (rgbOriginal != null) {
            if (rgbOriginal.length == rgbRecuperada.length) {
                ImagenUtil.Diferencias d = ImagenUtil.diferencias(rgbOriginal, rgbRecuperada, ancho, alto);
                vistaDiferencias.setImagen(d.imagen());
                sb.append(String.format("Píxeles distintos: %s de %s (%.4f %%)%n",
                        AppCifradorImagenes.miles(d.pixelesDistintos()), AppCifradorImagenes.miles(d.totalPixeles()),
                        100.0 * d.pixelesDistintos() / d.totalPixeles()));
            } else {
                vistaDiferencias.setTextoVacio("Las imágenes tienen tamaños distintos");
                sb.append("Las imágenes tienen dimensiones distintas.\n");
            }
        }

        sb.append("\nComo dato informativo, SHA-256 de los ARCHIVOS:\n");
        sb.append("  original:   ").append(hashArchivo(archivoOriginal)).append('\n');
        sb.append("  recuperada: ").append(hashArchivo(archivoRecuperada)).append('\n');
        sb.append("  (Pueden diferir aunque los píxeles sean idénticos: cada formato comprime y guarda\n"
                + "   metadatos a su manera, y un JPG original se recupera como PNG sin pérdida.)\n");
        detalle.setText(sb.toString());
        detalle.setCaretPosition(0);

        pintarVeredicto(coincide, coincide
                ? " SHA-256 COINCIDE: la imagen original se recuperó exactamente"
                : " SHA-256 NO COINCIDE: la imagen recuperada es diferente");
        if (manual) app.log("Validación manual: " + (coincide ? "SHA-256 coincide." : "SHA-256 NO coincide."));
    }

    private static String hashArchivo(File f) {
        if (f == null) return "(sin archivo)";
        try {
            return ImagenUtil.sha256Hex(Files.readAllBytes(f.toPath())) + "  " + f.getName();
        } catch (Exception e) {
            return "(no se pudo leer)";
        }
    }

    private void pintarVeredicto(Boolean ok, String texto) {
        veredicto.setText(texto);
        if (ok == null) {
            veredicto.setBackground(new Color(235, 235, 235));
            veredicto.setForeground(Color.DARK_GRAY);
        } else if (ok) {
            veredicto.setBackground(new Color(212, 237, 218));
            veredicto.setForeground(new Color(21, 87, 36));
        } else {
            veredicto.setBackground(new Color(248, 215, 218));
            veredicto.setForeground(new Color(114, 28, 36));
        }
    }
}
