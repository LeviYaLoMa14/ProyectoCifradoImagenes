import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Locale;

/**
 * =====================================================================
 *  ImagenUtil.java - lectura de imágenes y conversión a bytes
 * ---------------------------------------------------------------------
 *  - Lee BMP, PNG, JPG y JPEG.
 *  - Obtiene dimensiones, formato y tamaño del archivo en bytes.
 *  - Obtiene los componentes R, G, B de cada píxel y los convierte en
 *    una secuencia de bytes:  R0 G0 B0 R1 G1 B1 ...  (fila por fila).
 *  - Reconstruye una imagen a partir de esa secuencia.
 *  - Calcula SHA-256 y la imagen de diferencias para la validación.
 * =====================================================================
 */
public final class ImagenUtil {

    public static final String[] EXTENSIONES = {"bmp", "png", "jpg", "jpeg"};
    private static final HexFormat HEX = HexFormat.of();

    private ImagenUtil() { }

    /** Todo lo que se sabe de una imagen cargada. */
    public record DatosImagen(File archivo, String formato, int ancho, int alto,
                              long tamArchivo, BufferedImage imagen, byte[] rgb) {
        public long pixeles() { return (long) ancho * alto; }
    }

    /** Lee la imagen, valida el formato y extrae su secuencia de bytes RGB. */
    public static DatosImagen cargar(File f) throws IOException {
        String ext = extension(f);
        boolean soportado = false;
        for (String e : EXTENSIONES) if (e.equals(ext)) soportado = true;
        if (!soportado) throw new IOException("Formato no soportado (." + ext + "). Usa BMP, PNG, JPG o JPEG.");

        String formato = ext.toUpperCase(Locale.ROOT);
        try (ImageInputStream in = ImageIO.createImageInputStream(f)) {   // formato real del contenido
            Iterator<ImageReader> lectores = ImageIO.getImageReaders(in);
            if (lectores.hasNext()) formato = lectores.next().getFormatName().toUpperCase(Locale.ROOT);
        }
        BufferedImage img = ImageIO.read(f);
        if (img == null) throw new IOException("No se pudo leer la imagen: " + f.getName());
        return new DatosImagen(f, formato, img.getWidth(), img.getHeight(), f.length(), img, aBytesRGB(img));
    }

    /**
     * Recorre los píxeles fila por fila y separa los componentes.
     * getRGB() regresa un int con 4 bytes: [alfa][rojo][verde][azul].
     * Si el píxel es transparente se mezcla con blanco.
     */
    public static byte[] aBytesRGB(BufferedImage img) {
        int w = img.getWidth(), h = img.getHeight();
        byte[] rgb = new byte[w * h * 3];
        int pos = 0;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int argb = img.getRGB(x, y);
                int a = (argb >>> 24) & 0xFF;
                int r = (argb >> 16) & 0xFF;
                int g = (argb >> 8) & 0xFF;
                int b = argb & 0xFF;
                if (a < 255) {                       // mezcla con fondo blanco
                    r = (r * a + 255 * (255 - a)) / 255;
                    g = (g * a + 255 * (255 - a)) / 255;
                    b = (b * a + 255 * (255 - a)) / 255;
                }
                rgb[pos++] = (byte) r;
                rgb[pos++] = (byte) g;
                rgb[pos++] = (byte) b;
            }
        }
        return rgb;
    }

    /**
     * Construye una imagen a partir de bytes R G B. Si hay más bytes que
     * píxeles (cifrado con relleno o RSA) solo se usan los primeros;
     * si hay menos, el resto queda en negro.
     */
    public static BufferedImage desdeBytesRGB(byte[] datos, int ancho, int alto) {
        BufferedImage img = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
        int pos = 0;
        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                int r = 0, g = 0, b = 0;
                if (pos + 2 < datos.length) {
                    r = datos[pos] & 0xFF;
                    g = datos[pos + 1] & 0xFF;
                    b = datos[pos + 2] & 0xFF;
                }
                img.setRGB(x, y, (r << 16) | (g << 8) | b);
                pos += 3;
            }
        }
        return img;
    }

    /** Guarda en PNG o BMP (formatos sin pérdida) según la extensión. */
    public static File guardar(BufferedImage img, File f) throws IOException {
        String ext = extension(f);
        if (!ext.equals("png") && !ext.equals("bmp")) {
            f = new File(f.getPath() + ".png");
            ext = "png";
        }
        if (!ImageIO.write(img, ext, f)) throw new IOException("No se pudo guardar: " + f.getName());
        return f;
    }

    // ------------------------------------------------------------------
    //  Validación y análisis
    // ------------------------------------------------------------------

    public static String sha256Hex(byte[] datos) {
        return HEX.formatHex(GestorLlaves.sha256(datos));
    }

    public static String hex(byte[] datos) {
        return HEX.formatHex(datos);
    }

    /** Resultado de comparar dos imágenes píxel por píxel. */
    public record Diferencias(BufferedImage imagen, long pixelesDistintos, long totalPixeles) { }

    /**
     * Imagen de diferencias: los píxeles iguales se muestran atenuados en
     * gris (para conservar la referencia) y los distintos en rojo intenso.
     */
    public static Diferencias diferencias(byte[] a, byte[] b, int ancho, int alto) {
        BufferedImage img = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
        long distintos = 0;
        int pos = 0;
        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                boolean igual = pos + 2 < a.length && pos + 2 < b.length
                        && a[pos] == b[pos] && a[pos + 1] == b[pos + 1] && a[pos + 2] == b[pos + 2];
                if (igual) {
                    int gris = ((a[pos] & 0xFF) + (a[pos + 1] & 0xFF) + (a[pos + 2] & 0xFF)) / 3;
                    gris = 40 + gris / 4;                               // atenuado
                    img.setRGB(x, y, (gris << 16) | (gris << 8) | gris);
                } else {
                    img.setRGB(x, y, 0xFF2020);
                    distintos++;
                }
                pos += 3;
            }
        }
        return new Diferencias(img, distintos, (long) ancho * alto);
    }

    /** Cuántos bloques de tamaño n aparecen repetidos (indicador de patrones). */
    public static long bloquesRepetidos(byte[] datos, int n) {
        HashSet<String> vistos = new HashSet<>();
        long repetidos = 0;
        for (int i = 0; i + n <= datos.length; i += n) {
            String bloque = HEX.formatHex(datos, i, i + n);
            if (!vistos.add(bloque)) repetidos++;
        }
        return repetidos;
    }

    public static String extension(File f) {
        String nombre = f.getName();
        int punto = nombre.lastIndexOf('.');
        return punto < 0 ? "" : nombre.substring(punto + 1).toLowerCase(Locale.ROOT);
    }
}
