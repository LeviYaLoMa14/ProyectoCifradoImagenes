import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;

/**
 * Módulo 4: cifrado y descifrado.
 * Cifra la secuencia RGB, muestra cómo se ven los bytes cifrados,
 * exporta los datos cifrados (.cif), descifra y guarda la imagen recuperada.
 */
public class PestanaCifrado extends JPanel implements AppCifradorImagenes.Modulo {

    private final AppCifradorImagenes app;
    private final JLabel lblConfig = new JLabel(" ");
    private final PanelImagen vistaOriginal = new PanelImagen("Original");
    private final PanelImagen vistaCifrada = new PanelImagen("Cifrada (bytes cifrados vistos como píxeles)");
    private final PanelImagen vistaRecuperada = new PanelImagen("Recuperada (descifrada)");
    private final JTextArea detalle = AppCifradorImagenes.areaTexto(9, 80);

    PestanaCifrado(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        lblConfig.setFont(lblConfig.getFont().deriveFont(Font.BOLD, 14f));
        JPanel botones = new JPanel(new GridLayout(2, 1));
        botones.add(AppCifradorImagenes.fila(
                new JLabel("Cifrado:   "),
                AppCifradorImagenes.boton("Cifrar imagen", this::cifrar),
                AppCifradorImagenes.boton("Exportar datos cifrados (.cif)...", this::exportar),
                AppCifradorImagenes.boton("Guardar vista cifrada (PNG)...", this::guardarVistaCifrada)));
        botones.add(AppCifradorImagenes.fila(
                new JLabel("Descifrado:"),
                AppCifradorImagenes.boton("Descifrar resultado actual", () -> descifrar(app.estado.cifrado)),
                AppCifradorImagenes.boton("Abrir .cif y descifrar...", this::abrirYDescifrar),
                AppCifradorImagenes.boton("Guardar imagen recuperada...", this::guardarRecuperada)));
        JPanel arriba = new JPanel(new BorderLayout());
        arriba.add(lblConfig, BorderLayout.NORTH);
        arriba.add(botones, BorderLayout.CENTER);
        add(arriba, BorderLayout.NORTH);

        JPanel vistas = new JPanel(new GridLayout(1, 3, 8, 0));
        vistas.add(vistaOriginal);
        vistas.add(vistaCifrada);
        vistas.add(vistaRecuperada);

        JScrollPane scroll = new JScrollPane(detalle);
        scroll.setBorder(BorderFactory.createTitledBorder("Detalle de la operación"));
        JSplitPane centro = new JSplitPane(JSplitPane.VERTICAL_SPLIT, vistas, scroll);
        centro.setResizeWeight(0.72);
        add(centro, BorderLayout.CENTER);
    }

    private void cifrar() {
        Estado e = app.estado;
        if (e.imagen == null) { app.error("Primero selecciona una imagen (pestaña 1)."); return; }
        if (e.descripcionLlave(e.algoritmo) == null) {
            app.error("Falta la llave " + Estado.nombreAlgoritmo(e.algoritmo) + " (pestaña 3).");
            return;
        }
        String alg = e.algoritmo, modo = e.modo;
        ImagenUtil.DatosImagen img = e.imagen;
        String desc = "Cifrando con " + Estado.nombreAlgoritmo(alg) + (alg.equals("RSA") ? "" : "-" + modo);
        long[] tiempo = new long[1];
        app.enSegundoPlano(desc, p -> {
            long t0 = System.nanoTime();
            ArchivoCifrado a = MotorCifrado.cifrar(img, alg, modo, e.llavero, p);
            tiempo[0] = System.nanoTime() - t0;
            BufferedImage vista = ImagenUtil.desdeBytesRGB(a.datos(), a.ancho(), a.alto());
            return new Object[]{a, vista};
        }, r -> {
            e.cifrado = (ArchivoCifrado) r[0];
            e.imagenCifrada = (BufferedImage) r[1];
            e.rgbRecuperado = null;
            e.imagenRecuperada = null;
            e.archivoRecuperado = null;
            ArchivoCifrado a = e.cifrado;
            app.log("Cifrado " + a.detalleLlave() + " " + a.modo() + " en " + ms(tiempo[0]) + ": "
                    + AppCifradorImagenes.miles(a.longitudOriginal()) + " → " + AppCifradorImagenes.miles(a.datos().length) + " bytes"
                    + (a.iv().length > 0 ? ", IV = " + ImagenUtil.hex(a.iv()) : ""));
            app.log("Exporta los datos cifrados con \"Exportar datos cifrados (.cif)\".");
            detalle.setText(textoCifrado(a, tiempo[0]));
        });
    }

    private void exportar() {
        ArchivoCifrado a = app.estado.cifrado;
        if (a == null) { app.error("Primero cifra una imagen."); return; }
        String sugerido = AppCifradorImagenes.base(a.nombreOriginal()) + "_" + a.algoritmo() + "_" + a.modo() + ".cif";
        File f = app.elegirGuardar("Exportar datos cifrados", sugerido, "cif");
        if (f == null) return;
        try {
            a.escribir(f);
            app.log("Datos cifrados exportados: " + f.getAbsolutePath() + " (" + AppCifradorImagenes.miles(f.length()) + " bytes)");
        } catch (Exception ex) {
            app.error("No se pudo exportar: " + ex.getMessage());
        }
    }

    private void guardarVistaCifrada() {
        if (app.estado.imagenCifrada == null) { app.error("Primero cifra una imagen."); return; }
        ArchivoCifrado a = app.estado.cifrado;
        String sugerido = AppCifradorImagenes.base(a.nombreOriginal()) + "_cifrada_" + a.algoritmo() + "_" + a.modo() + ".png";
        File f = app.elegirGuardar("Guardar vista de la imagen cifrada", sugerido, "png");
        if (f == null) return;
        try {
            f = ImagenUtil.guardar(app.estado.imagenCifrada, f);
            app.log("Vista cifrada guardada: " + f.getAbsolutePath()
                    + "  (es solo una visualización; para descifrar se usa el .cif)");
        } catch (Exception ex) {
            app.error(ex.getMessage());
        }
    }

    private void abrirYDescifrar() {
        File f = app.elegirAbrir("Abrir datos cifrados", "Datos cifrados (.cif)", "cif");
        if (f == null) return;
        try {
            ArchivoCifrado a = ArchivoCifrado.leer(f);
            app.estado.cifrado = a;
            app.estado.imagenCifrada = ImagenUtil.desdeBytesRGB(a.datos(), a.ancho(), a.alto());
            app.log("Abierto " + f.getName() + ": " + a.detalleLlave() + " " + a.modo() + ", "
                    + a.ancho() + "x" + a.alto() + ", imagen original \"" + a.nombreOriginal() + "\"");
            if (!a.algoritmo().equals(app.estado.algoritmo)) {
                app.estado.algoritmo = a.algoritmo();
                app.log("La configuración cambió a " + Estado.nombreAlgoritmo(a.algoritmo()) + " según el archivo.");
            }
            if (!a.modo().equals("BLOQUES")) app.estado.modo = a.modo();
            descifrar(a);
        } catch (Exception ex) {
            app.error("No se pudo abrir: " + ex.getMessage());
        }
    }

    private void descifrar(ArchivoCifrado a) {
        if (a == null) { app.error("No hay datos cifrados: cifra una imagen o abre un archivo .cif."); return; }
        Estado e = app.estado;
        long[] tiempo = new long[1];
        app.enSegundoPlano("Descifrando " + a.detalleLlave() + " " + a.modo(), p -> {
            long t0 = System.nanoTime();
            byte[] rgb = MotorCifrado.descifrar(a, e.llavero, p);
            tiempo[0] = System.nanoTime() - t0;
            return new Object[]{rgb, ImagenUtil.desdeBytesRGB(rgb, a.ancho(), a.alto())};
        }, r -> {
            e.rgbRecuperado = (byte[]) r[0];
            e.imagenRecuperada = (BufferedImage) r[1];
            e.archivoRecuperado = null;
            boolean igual = java.util.Arrays.equals(GestorLlaves.sha256(e.rgbRecuperado), a.sha256Original());
            app.log("Descifrado en " + ms(tiempo[0]) + ". SHA-256 " + (igual
                    ? "COINCIDE con el de la imagen original."
                    : "NO coincide: la llave no es la correcta."));
            app.log("Guarda la imagen con \"Guardar imagen recuperada\" y revisa la pestaña 5.");
            detalle.setText(textoCifrado(a, -1) + "\n" + "Descifrado en " + ms(tiempo[0])
                    + "   SHA-256 recuperada: " + ImagenUtil.sha256Hex(e.rgbRecuperado)
                    + (igual ? "   ✔ coincide" : "   ✘ NO coincide"));
        });
    }

    private void guardarRecuperada() {
        Estado e = app.estado;
        if (e.imagenRecuperada == null) { app.error("Primero descifra una imagen."); return; }
        String sugerido = AppCifradorImagenes.base(e.cifrado.nombreOriginal()) + "_recuperada.png";
        File f = app.elegirGuardar("Guardar imagen recuperada (PNG o BMP)", sugerido, "png");
        if (f == null) return;
        try {
            f = ImagenUtil.guardar(e.imagenRecuperada, f);
            e.archivoRecuperado = f;
            app.log("Imagen recuperada guardada: " + f.getAbsolutePath());
        } catch (Exception ex) {
            app.error(ex.getMessage());
        }
    }

    private String textoCifrado(ArchivoCifrado a, long nanos) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("Algoritmo: %-12s Modo: %-8s Imagen: %s (%dx%d)%n",
                a.detalleLlave(), a.modo().equals("BLOQUES") ? "(ninguno)" : a.modo(),
                a.nombreOriginal(), a.ancho(), a.alto()));
        sb.append(String.format("Bytes originales: %s   Bytes cifrados: %s   Diferencia: %+d bytes%s%n",
                AppCifradorImagenes.miles(a.longitudOriginal()), AppCifradorImagenes.miles(a.datos().length),
                a.datos().length - a.longitudOriginal(), explicarDiferencia(a)));
        sb.append("IV: ").append(a.iv().length == 0 ? "(no usa)" : ImagenUtil.hex(a.iv())).append('\n');
        int n = tamBloque(a);
        if (n > 0) {
            sb.append(String.format("Bloques cifrados repetidos (de %d bytes): %s de %s%n", n,
                    AppCifradorImagenes.miles(ImagenUtil.bloquesRepetidos(a.datos(), n)),
                    AppCifradorImagenes.miles(a.datos().length / n)));
        }
        sb.append("SHA-256 original (RGB): ").append(ImagenUtil.hex(a.sha256Original())).append('\n');
        if (nanos >= 0) sb.append("Tiempo de cifrado: ").append(ms(nanos)).append('\n');
        return sb.toString();
    }

    private static String explicarDiferencia(ArchivoCifrado a) {
        if (a.algoritmo().equals("RSA")) return "  (cada bloque cifrado ocupa lo mismo que n)";
        return switch (a.modo()) {
            case "ECB", "CBC" -> "  (relleno PKCS#7)";
            default -> "  (CFB no usa relleno)";
        };
    }

    private int tamBloque(ArchivoCifrado a) {
        return switch (a.algoritmo()) {
            case "AES" -> 16;
            case "DES" -> 8;
            case "HILL" -> Integer.parseInt(a.detalleLlave().replaceAll("^\\D*(\\d+).*$", "$1"));   // "Hill 3x3" -> 3
            default -> (Integer.parseInt(a.detalleLlave().replaceAll("^\\D*(\\d+).*$", "$1")) + 7) / 8;   // "RSA-2048" -> 256
        };
    }

    private static String ms(long nanos) {
        return String.format("%.0f ms", nanos / 1e6);
    }

    @Override
    public void refrescar() {
        Estado e = app.estado;
        String llave = e.descripcionLlave(e.algoritmo);
        lblConfig.setText("Configuración actual:  " + Estado.nombreAlgoritmo(e.algoritmo)
                + (e.algoritmo.equals("RSA") ? "" : "  ·  modo " + e.modo)
                + "  ·  llave: " + (llave == null ? "FALTA (pestaña 3)" : llave)
                + "  ·  imagen: " + (e.imagen == null ? "FALTA (pestaña 1)" : e.imagen.archivo().getName()));
        vistaOriginal.setImagen(e.imagen == null ? null : e.imagen.imagen());
        vistaCifrada.setImagen(e.imagenCifrada);
        vistaRecuperada.setImagen(e.imagenRecuperada);
    }
}
