import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.Arrays;

/**
 * Módulo 6: comparativa de modos.
 * Cifra la misma imagen con Hill, DES, AES (en ECB, CBC y CFB) y RSA,
 * la descifra para verificar con SHA-256 y muestra todo en una cuadrícula.
 */
public class PestanaComparativa extends JPanel implements AppCifradorImagenes.Modulo {

    private final AppCifradorImagenes app;
    private final PanelImagen vista = new PanelImagen(null);
    private final JTextArea resumen = AppCifradorImagenes.areaTexto(20, 38);

    private static final String[] FILAS = {"HILL", "DES", "AES", "RSA"};
    private static final String[] COLUMNAS = {"Original", "ECB", "CBC", "CFB"};

    PestanaComparativa(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(AppCifradorImagenes.fila(
                AppCifradorImagenes.boton("Generar comparativa", this::generar),
                AppCifradorImagenes.boton("Guardar comparativa (PNG)...", this::guardar),
                new JLabel("   Usa las llaves actuales; si falta alguna, genera una nueva.")), BorderLayout.NORTH);
        vista.setTextoVacio("Pulsa \"Generar comparativa\"");
        JScrollPane scroll = new JScrollPane(resumen);
        scroll.setBorder(BorderFactory.createTitledBorder("Resumen"));
        JSplitPane centro = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, vista, scroll);
        centro.setResizeWeight(0.78);
        add(centro, BorderLayout.CENTER);
    }

    private void generar() {
        Estado e = app.estado;
        if (e.imagen == null) { app.error("Primero selecciona una imagen (pestaña 1)."); return; }
        MotorCifrado.Llavero ll = e.llavero;
        if (ll.hill == null) { ll.hill = GestorLlaves.generarHill(3); app.log("Comparativa: se generó llave Hill 3x3."); }
        if (ll.des == null) { ll.des = GestorLlaves.generarDES(); app.log("Comparativa: se generó llave DES."); }
        if (ll.aes == null) { ll.aes = GestorLlaves.generarAES(128); app.log("Comparativa: se generó llave AES-128."); }
        boolean generarRSA = ll.rsa == null || !ll.rsa.esPrivada();
        ImagenUtil.DatosImagen img = e.imagen;

        app.enSegundoPlano("Generando comparativa", p -> {
            if (generarRSA) ll.rsa = RSA.generar(2048);
            BufferedImage[][] celdas = new BufferedImage[FILAS.length][COLUMNAS.length];
            String[] etiquetas = new String[FILAS.length];
            StringBuilder sb = new StringBuilder();
            sb.append("Imagen: ").append(img.archivo().getName()).append(" (").append(img.ancho())
              .append("x").append(img.alto()).append(")\n\n");
            sb.append("Combinación      Repetidos  SHA-256  Tiempo\n");
            sb.append("---------------  ---------  -------  ------\n");
            int total = 10, hecho = 0;

            for (int f = 0; f < FILAS.length; f++) {
                String alg = FILAS[f];
                celdas[f][0] = img.imagen();
                for (int c = 1; c < COLUMNAS.length; c++) {
                    String modo = COLUMNAS[c];
                    if (alg.equals("RSA") && c > 1) { celdas[f][c] = null; continue; }   // no aplica
                    long t0 = System.nanoTime();
                    ArchivoCifrado a = MotorCifrado.cifrar(img, alg, modo, ll, null);
                    byte[] rgb = MotorCifrado.descifrar(a, ll, null);
                    long t = System.nanoTime() - t0;
                    boolean ok = Arrays.equals(GestorLlaves.sha256(rgb), a.sha256Original());
                    celdas[f][c] = ImagenUtil.desdeBytesRGB(a.datos(), a.ancho(), a.alto());
                    etiquetas[f] = a.detalleLlave();
                    int n = alg.equals("RSA") ? RSA.tamBloqueCifrado(ll.rsa)
                            : MotorCifrado.crearCifradorBloque(alg, ll).getTamBloque();
                    sb.append(String.format("%-16s %9s  %-7s  %.1f s%n",
                            a.detalleLlave() + (alg.equals("RSA") ? "" : " " + modo),
                            AppCifradorImagenes.miles(ImagenUtil.bloquesRepetidos(a.datos(), n)),
                            ok ? "igual" : "DIFIERE", t / 1e9));
                    p.accept(++hecho / (double) total);
                }
            }
            sb.append("""

                Repetidos: bloques cifrados que son copia de
                otro. Si hay muchos, se filtra la estructura
                de la imagen (ECB y RSA de libro).

                SHA-256: comparación de la imagen original con
                la recuperada después de descifrar.

                RSA no usa modos de operación: cifra bloques
                independientes, por eso se comporta como ECB.""");
            return new Object[]{dibujar(celdas, etiquetas), sb.toString()};
        }, r -> {
            vista.setImagen((BufferedImage) r[0]);
            resumen.setText((String) r[1]);
            resumen.setCaretPosition(0);
            if (generarRSA) app.log("Comparativa: se generaron llaves RSA-2048.");
            app.log("Comparativa generada.");
        });
    }

    private void guardar() {
        if (vista.getImagen() == null) { app.error("Primero genera la comparativa."); return; }
        String base = app.estado.imagen == null ? "imagen" : AppCifradorImagenes.base(app.estado.imagen.archivo());
        File f = app.elegirGuardar("Guardar comparativa", base + "_comparativa.png", "png");
        if (f == null) return;
        try {
            f = ImagenUtil.guardar(vista.getImagen(), f);
            app.log("Comparativa guardada: " + f.getAbsolutePath());
        } catch (Exception ex) {
            app.error(ex.getMessage());
        }
    }

    /** Dibuja la cuadrícula: filas = algoritmos, columnas = Original, ECB, CBC, CFB. */
    private static BufferedImage dibujar(BufferedImage[][] celdas, String[] etiquetas) {
        BufferedImage muestra = celdas[0][0];
        double proporcion = (double) muestra.getHeight() / muestra.getWidth();
        int cw = 420, ch = (int) Math.round(420 * proporcion);
        if (ch > 420) { ch = 420; cw = (int) Math.round(420 / proporcion); }
        cw = Math.max(cw, 140);
        ch = Math.max(ch, 140);
        int margen = 14, encabezado = 42, etiqueta = 150;
        int W = etiqueta + COLUMNAS.length * (cw + margen) + margen;
        int H = encabezado + FILAS.length * (ch + margen) + margen;

        BufferedImage out = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = out.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.setColor(new Color(245, 245, 245));
        g.fillRect(0, 0, W, H);

        Font fCol = new Font(Font.SANS_SERIF, Font.BOLD, 24);
        Font fFila = new Font(Font.SANS_SERIF, Font.BOLD, 20);
        Font fNota = new Font(Font.SANS_SERIF, Font.BOLD, 16);
        g.setColor(Color.BLACK);
        g.setFont(fCol);
        FontMetrics fm = g.getFontMetrics();
        for (int c = 0; c < COLUMNAS.length; c++) {
            int x = etiqueta + margen + c * (cw + margen);
            g.drawString(COLUMNAS[c], x + (cw - fm.stringWidth(COLUMNAS[c])) / 2, 30);
        }

        for (int f = 0; f < FILAS.length; f++) {
            int y = encabezado + f * (ch + margen);
            g.setColor(Color.BLACK);
            g.setFont(fFila);
            String etq = etiquetas[f] != null ? etiquetas[f] : FILAS[f];
            g.drawString(etq, 10, y + ch / 2 + 7);
            for (int c = 0; c < COLUMNAS.length; c++) {
                int x = etiqueta + margen + c * (cw + margen);
                BufferedImage im = celdas[f][c];
                if (im == null) {                                   // RSA en CBC/CFB
                    g.setColor(new Color(225, 225, 225));
                    g.fillRect(x, y, cw, ch);
                    g.setColor(Color.DARK_GRAY);
                    g.setFont(fNota);
                    FontMetrics fn = g.getFontMetrics();
                    String t1 = "No aplica", t2 = "RSA no usa modos";
                    g.drawString(t1, x + (cw - fn.stringWidth(t1)) / 2, y + ch / 2 - 4);
                    g.drawString(t2, x + (cw - fn.stringWidth(t2)) / 2, y + ch / 2 + 18);
                } else {
                    double esc = Math.min((double) cw / im.getWidth(), (double) ch / im.getHeight());
                    int w = (int) (im.getWidth() * esc), h = (int) (im.getHeight() * esc);
                    g.drawImage(im, x + (cw - w) / 2, y + (ch - h) / 2, w, h, null);
                    if (FILAS[f].equals("RSA") && c == 1) {         // aclaración en la celda de RSA
                        g.setColor(new Color(0, 0, 0, 170));
                        g.fillRect(x, y + ch - 26, cw, 26);
                        g.setColor(Color.WHITE);
                        g.setFont(fNota);
                        g.drawString("RSA por bloques (sin modo)", x + 8, y + ch - 8);
                    }
                }
                g.setColor(Color.GRAY);
                g.drawRect(x, y, cw, ch);
            }
        }
        g.dispose();
        return out;
    }

    @Override
    public void refrescar() {
        // La comparativa solo cambia cuando se pulsa "Generar comparativa".
    }
}
