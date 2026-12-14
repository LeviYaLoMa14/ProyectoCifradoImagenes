import javax.swing.*;
import java.awt.*;

/**
 * Módulo 2: configuración.
 * Selección del algoritmo (Hill, DES, AES, RSA) y del modo de operación
 * (ECB, CBC, CFB). Muestra la descripción y las fórmulas de lo elegido.
 */
public class PestanaConfiguracion extends JPanel implements AppCifradorImagenes.Modulo {

    private final AppCifradorImagenes app;
    private final ButtonGroup grupoAlg = new ButtonGroup();
    private final ButtonGroup grupoModo = new ButtonGroup();
    private final JRadioButton[] botonesAlg = new JRadioButton[4];
    private final JRadioButton[] botonesModo = new JRadioButton[3];
    private final JLabel notaModo = new JLabel(" ");
    private final JLabel estadoLlave = new JLabel(" ");
    private final JTextArea descripcion = AppCifradorImagenes.areaTexto(20, 70);

    private static final String[] ETIQUETAS_ALG = {
        "Hill  (clásico, matriz mod 256)", "DES  (simétrico, bloque 64 bits)",
        "AES  (simétrico, bloque 128 bits)", "RSA  (asimétrico)"};

    PestanaConfiguracion(AppCifradorImagenes app) {
        this.app = app;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel panelAlg = new JPanel(new GridLayout(0, 1, 0, 2));
        panelAlg.setBorder(BorderFactory.createTitledBorder("Algoritmo"));
        for (int i = 0; i < 4; i++) {
            String alg = MotorCifrado.ALGORITMOS[i];
            botonesAlg[i] = new JRadioButton(ETIQUETAS_ALG[i]);
            botonesAlg[i].addActionListener(e -> { app.estado.algoritmo = alg; cambio(); });
            grupoAlg.add(botonesAlg[i]);
            panelAlg.add(botonesAlg[i]);
        }

        JPanel panelModo = new JPanel(new GridLayout(0, 1, 0, 2));
        panelModo.setBorder(BorderFactory.createTitledBorder("Modo de operación"));
        String[] etiquetas = {"ECB  (Electronic Codebook)", "CBC  (Cipher Block Chaining)", "CFB  (Cipher Feedback)"};
        for (int i = 0; i < 3; i++) {
            String modo = MotorCifrado.MODOS[i];
            botonesModo[i] = new JRadioButton(etiquetas[i]);
            botonesModo[i].addActionListener(e -> { app.estado.modo = modo; cambio(); });
            grupoModo.add(botonesModo[i]);
            panelModo.add(botonesModo[i]);
        }
        panelModo.add(notaModo);

        JPanel panelLlave = new JPanel(new BorderLayout(6, 6));
        panelLlave.setBorder(BorderFactory.createTitledBorder("Llave"));
        panelLlave.add(estadoLlave, BorderLayout.CENTER);
        panelLlave.add(AppCifradorImagenes.boton("Ir a generación de llaves →", () -> app.irAPestana(2)),
                BorderLayout.SOUTH);

        JPanel izquierda = new JPanel();
        izquierda.setLayout(new BoxLayout(izquierda, BoxLayout.Y_AXIS));
        izquierda.add(panelAlg);
        izquierda.add(Box.createVerticalStrut(8));
        izquierda.add(panelModo);
        izquierda.add(Box.createVerticalStrut(8));
        izquierda.add(panelLlave);
        izquierda.add(Box.createVerticalGlue());
        JPanel contenedor = new JPanel(new BorderLayout());
        contenedor.add(izquierda, BorderLayout.NORTH);
        contenedor.setPreferredSize(new Dimension(330, 10));

        descripcion.setLineWrap(true);
        descripcion.setWrapStyleWord(true);
        JScrollPane scroll = new JScrollPane(descripcion);
        scroll.setBorder(BorderFactory.createTitledBorder("Descripción de la configuración elegida"));

        add(contenedor, BorderLayout.WEST);
        add(scroll, BorderLayout.CENTER);
    }

    private void cambio() {
        app.log("Configuración: " + Estado.nombreAlgoritmo(app.estado.algoritmo)
                + (app.estado.algoritmo.equals("RSA") ? " (sin modo de operación)" : " · " + app.estado.modo));
        app.refrescarTodo();
    }

    @Override
    public void refrescar() {
        Estado e = app.estado;
        for (int i = 0; i < 4; i++) botonesAlg[i].setSelected(MotorCifrado.ALGORITMOS[i].equals(e.algoritmo));
        boolean conModo = MotorCifrado.esSimetricoOHill(e.algoritmo);
        for (int i = 0; i < 3; i++) {
            botonesModo[i].setEnabled(conModo);
            botonesModo[i].setSelected(MotorCifrado.MODOS[i].equals(e.modo));
        }
        notaModo.setText(conModo ? " " : "<html><i>RSA no usa modos de operación: cifra<br>bloques independientes.</i></html>");
        String llave = e.descripcionLlave(e.algoritmo);
        estadoLlave.setText(llave == null
                ? "<html><font color='#b00000'>Falta generar o cargar la llave.</font></html>"
                : "<html><font color='#006000'>Lista: " + llave + "</font></html>");
        descripcion.setText(textoAlgoritmo(e.algoritmo) + "\n\n" + (conModo ? textoModo(e.modo) : ""));
        descripcion.setCaretPosition(0);
    }

    static String textoAlgoritmo(String alg) {
        return switch (alg) {
            case "HILL" -> """
                CIFRADO DE HILL (criptografía clásica)
                Cifrado poligráfico: cada bloque de n bytes se multiplica por una matriz llave K de n×n.
                  Cifrar:     C = K · P      (mod 256)
                  Descifrar:  P = K⁻¹ · C    (mod 256)
                Se trabaja módulo 256 porque cada byte de la imagen vale de 0 a 255.
                K⁻¹ = det(K)⁻¹ · adj(K) (mod 256). Existe solo si mcd(det(K), 256) = 1, es decir, si det(K) es impar.
                El inverso de det(K) se calcula con el Algoritmo de Euclides Extendido.

                Seguridad: es LINEAL. Con n bloques claros y sus cifrados conocidos se puede despejar K
                (ataque de texto claro conocido). Además K·0 = 0: los píxeles negros quedan negros en ECB.
                Tiene valor didáctico; no debe usarse para proteger información real.""";
            case "DES" -> """
                DES - Data Encryption Standard (criptografía simétrica)
                Red de Feistel de 16 rondas. Bloque de 64 bits (8 bytes). Llave de 64 bits, de los cuales
                56 son efectivos y 8 son de paridad.
                

                Seguridad: el espacio de llaves es de solo 2^56. Fue roto por fuerza bruta en 1998-1999
                (EFF "Deep Crack"). Existen 4 llaves débiles y 12 semidébiles, que el programa rechaza.
                Hoy se considera obsoleto; su reemplazo es AES.""";
            case "AES" -> """
                AES - Advanced Encryption Standard (criptografía simétrica, FIPS 197)
                Red de sustitución-permutación (Rijndael). Bloque de 128 bits (16 bytes).
                Llave de 128, 192 o 256 bits con 10, 12 o 14 rondas.
                Cada ronda: SubBytes (S-box), ShiftRows, MixColumns y AddRoundKey.
                

                Seguridad: es el estándar actual; no se conocen ataques prácticos contra el algoritmo.
                Aun así, la seguridad depende del modo: con ECB la imagen sigue mostrando su silueta.""";
            default -> """
                RSA (criptografía asimétrica)
                Generación de llaves:  n = p·q,  φ(n) = (p-1)(q-1),  e = 65537,  d = e⁻¹ mod φ(n)
                  Llave pública (n, e): cifrar.    Llave privada (n, d): descifrar.
                  Cifrar:     c = m^e mod n
                  Descifrar:  m = c^d mod n  (acelerado con el Teorema Chino del Residuo)
                d se calcula con nuestro Algoritmo de Euclides Extendido y las llaves se validan con
                Miller-Rabin. La imagen se parte en bloques de (bits(n) - 1) / 8 bytes para que m < n.

                Seguridad: se basa en la dificultad de factorizar n. Aquí se usa RSA sin el
                relleno OAEP: es DETERMINISTA, así que bloques iguales dan cifrados iguales y se ven
                patrones como en ECB. Además es mucho más lento que AES y el cifrado ocupa más bytes.
                En la práctica RSA no cifra datos grandes: cifra una llave simétrica (cifrado híbrido).""";
        };
    }

    static String textoModo(String modo) {
        return switch (modo) {
            case "ECB" -> """
                MODO ECB (Electronic Codebook)
                  Cifrar:     C_i = E_K(P_i)
                  Descifrar:  P_i = D_K(C_i)
                Cada bloque se cifra por separado: bloques claros iguales producen bloques cifrados
                iguales, por eso en la imagen cifrada se distingue la silueta. No usa IV.
                Necesita relleno (PKCS#7) para completar el último bloque. Paralelizable.""";
            case "CBC" -> """
                MODO CBC (Cipher Block Chaining)
                  Cifrar:     C_0 = E_K(P_0 ⊕ IV),    C_i = E_K(P_i ⊕ C_(i-1))
                  Descifrar:  P_0 = D_K(C_0) ⊕ IV,    P_i = D_K(C_i) ⊕ C_(i-1)
                Cada bloque depende de todos los anteriores y de un IV aleatorio: bloques iguales dan
                cifrados distintos y la imagen se ve como ruido. Necesita relleno (PKCS#7).
                El cifrado es secuencial; el descifrado se puede paralelizar. Un error en C_i daña P_i
                completo y el mismo bit de P_(i+1).""";
            default -> """
                MODO CFB (Cipher Feedback), segmento del tamaño del bloque
                  Cifrar:     C_0 = P_0 ⊕ E_K(IV),    C_i = P_i ⊕ E_K(C_(i-1))
                  Descifrar:  P_0 = C_0 ⊕ E_K(IV),    P_i = C_i ⊕ E_K(C_(i-1))
                Convierte el cifrador de bloque en uno de FLUJO: E_K genera un flujo de llave que se
                combina con XOR. No necesita relleno (el cifrado mide lo mismo que la imagen) y al
                descifrar también se usa E_K, nunca D_K. Usa IV aleatorio; la imagen se ve como ruido.""";
        };
    }
}
