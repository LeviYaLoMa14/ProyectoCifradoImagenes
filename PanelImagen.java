import javax.swing.BorderFactory;
import javax.swing.JPanel;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.util.function.BiConsumer;

/**
 * Recuadro que muestra una imagen escalada al espacio disponible,
 * conservando su proporción. Si la ventana crece, la imagen crece.
 * Opcionalmente avisa qué píxel de la imagen está bajo el cursor.
 */
public class PanelImagen extends JPanel {

    private BufferedImage imagen;
    private String textoVacio = "(sin imagen)";
    private int dibX, dibY, dibW, dibH;              // dónde se dibujó la imagen
    private BiConsumer<Integer, Integer> escuchaPixel;

    public PanelImagen(String titulo) {
        if (titulo != null) setBorder(BorderFactory.createTitledBorder(titulo));
        setPreferredSize(new Dimension(320, 260));
        MouseAdapter raton = new MouseAdapter() {
            @Override public void mouseMoved(MouseEvent e) { avisarPixel(e.getX(), e.getY()); }
            @Override public void mouseExited(MouseEvent e) { if (escuchaPixel != null) escuchaPixel.accept(-1, -1); }
        };
        addMouseMotionListener(raton);
        addMouseListener(raton);
    }

    public void setImagen(BufferedImage imagen) {
        this.imagen = imagen;
        repaint();
    }

    public BufferedImage getImagen() { return imagen; }

    public void setTextoVacio(String texto) {
        this.textoVacio = texto;
        repaint();
    }

    /** Recibe (x, y) del píxel de la imagen bajo el cursor, o (-1, -1) si está fuera. */
    public void setEscuchaPixel(BiConsumer<Integer, Integer> escucha) {
        this.escuchaPixel = escucha;
    }

    private void avisarPixel(int mx, int my) {
        if (escuchaPixel == null || imagen == null || dibW == 0) return;
        if (mx < dibX || my < dibY || mx >= dibX + dibW || my >= dibY + dibH) {
            escuchaPixel.accept(-1, -1);
            return;
        }
        int x = (int) ((long) (mx - dibX) * imagen.getWidth() / dibW);
        int y = (int) ((long) (my - dibY) * imagen.getHeight() / dibH);
        escuchaPixel.accept(Math.min(x, imagen.getWidth() - 1), Math.min(y, imagen.getHeight() - 1));
    }

    @Override
    protected void paintComponent(Graphics g0) {
        super.paintComponent(g0);
        Insets borde = getInsets();
        int anchoDisp = getWidth() - borde.left - borde.right - 8;
        int altoDisp = getHeight() - borde.top - borde.bottom - 8;
        if (anchoDisp <= 0 || altoDisp <= 0) return;

        if (imagen == null) {
            FontMetrics fm = g0.getFontMetrics();
            g0.setColor(Color.GRAY);
            g0.drawString(textoVacio, (getWidth() - fm.stringWidth(textoVacio)) / 2, getHeight() / 2);
            dibW = 0;
            return;
        }
        double escala = Math.min((double) anchoDisp / imagen.getWidth(), (double) altoDisp / imagen.getHeight());
        dibW = Math.max(1, (int) (imagen.getWidth() * escala));
        dibH = Math.max(1, (int) (imagen.getHeight() * escala));
        dibX = borde.left + (getWidth() - borde.left - borde.right - dibW) / 2;
        dibY = borde.top + (getHeight() - borde.top - borde.bottom - dibH) / 2;

        Graphics2D g = (Graphics2D) g0.create();
        // Al agrandar: píxeles nítidos (se aprecia el patrón de ECB). Al reducir: suavizado.
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, escala >= 1
                ? RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR
                : RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(imagen, dibX, dibY, dibW, dibH, null);
        g.dispose();
    }
}
