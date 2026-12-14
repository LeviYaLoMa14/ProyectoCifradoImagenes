import java.io.File;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

/**
 * =====================================================================
 *  PruebasProyecto.java - verificación automática del proyecto
 * ---------------------------------------------------------------------
 *   1. Aritmética: AE, AEE, inverso modular, Miller-Rabin.
 *   2. Vectores oficiales NIST SP 800-38A (AES-128) para ECB, CBC y CFB.
 *   3. Hill: K · K^-1 = I y validación de matrices no invertibles.
 *   4. RSA: ejemplo de libro (p=61, q=53) y llaves generadas.
 *   5. Ida y vuelta de TODAS las combinaciones con longitudes difíciles.
 *   6. Flujo completo con archivo .cif y validación SHA-256.
 *
 *  Ejecutar:  javac *.java && java PruebasProyecto
 * =====================================================================
 */
public class PruebasProyecto {

    static final HexFormat HEX = HexFormat.of();
    static int pruebas = 0, fallas = 0;

    public static void main(String[] args) throws Exception {
        System.out.println("Java " + Runtime.version() + "\n");

        // ---------------- 1. Aritmética ----------------
        titulo("1. Aritmética");
        verificar("mcd(26, 7) = 1", Aritmetica.mcd(26, 7) == 1);
        verificar("mcd(4864, 3458) = 38", Aritmetica.mcd(4864, 3458) == 38);
        long[] r = Aritmetica.aee(240, 46);
        verificar("AEE: 240·x + 46·y = mcd(240,46) = 2", r[0] == 2 && 240 * r[1] + 46 * r[2] == 2);
        verificar("7^-1 mod 26 = 15", Aritmetica.inversoModular(7, 26) == 15);
        verificar("3^-1 mod 256 = 171", Aritmetica.inversoModular(3, 256) == 171);
        verificar("2 no tiene inverso mod 256", lanza(() -> Aritmetica.inversoModular(2, 256)));
        verificar("Miller-Rabin: 2^127 - 1 es primo",
                Aritmetica.esProbablePrimo(BigInteger.TWO.pow(127).subtract(BigInteger.ONE), 40));
        verificar("Miller-Rabin: 561 (Carmichael) es compuesto", !Aritmetica.esProbablePrimo(BigInteger.valueOf(561), 40));

        // ---------------- 2. NIST SP 800-38A ----------------
        titulo("2. Vectores NIST SP 800-38A (AES-128)");
        CifradorBloqueJCA aes = new CifradorBloqueJCA("AES", HEX.parseHex("2b7e151628aed2a6abf7158809cf4f3c"));
        byte[] claro = HEX.parseHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        byte[] iv = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
        // ECB y CBC agregan un bloque de relleno al final: se comparan los 2 primeros bloques
        verificar("ECB (F.1.1)", HEX.formatHex(Arrays.copyOf(new ModoECB(aes).cifrar(claro, null), 32))
                .equals("3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"));
        verificar("CBC (F.2.1)", HEX.formatHex(Arrays.copyOf(new ModoCBC(aes).cifrar(claro, iv), 32))
                .equals("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"));
        verificar("CFB (F.3.13)", HEX.formatHex(new ModoCFB(aes).cifrar(claro, iv))
                .equals("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"));
        verificar("DES (vector de libro 133457799BBCDFF1)", HEX.formatHex(new CifradorBloqueJCA("DES",
                HEX.parseHex("133457799bbcdff1")).cifrarBloque(HEX.parseHex("0123456789abcdef")))
                .equals("85e813540f0ab405"));

        // ---------------- 3. Hill ----------------
        titulo("3. Hill (mod 256)");
        int[][] k = {{3, 2}, {5, 7}};                       // det = 11 (impar)
        CifradorHill hill = new CifradorHill(k);
        verificar("det([[3,2],[5,7]]) = 11", MatrizMod.determinante(k, 256) == 11);
        verificar("K · K^-1 = I", MatrizMod.esIdentidad(MatrizMod.multiplicar(k, hill.getInversa(), 256)));
        verificar("cifra [10, 20] = [70, 190]", Arrays.equals(hill.cifrarBloque(new byte[]{10, 20}),
                new byte[]{70, (byte) 190}));
        verificar("rechaza det par [[2,4],[6,8]]", CifradorHill.validar(new int[][]{{2, 4}, {6, 8}}) != null);
        Random azar = new Random(7);
        boolean todasInvertibles = true;
        for (int n = 2; n <= 8; n++) {
            int[][] kk = MatrizMod.aleatoriaInvertible(n, 256, azar);
            todasInvertibles &= MatrizMod.esIdentidad(MatrizMod.multiplicar(kk, MatrizMod.inversa(kk, 256), 256));
        }
        verificar("matrices aleatorias 2x2..8x8: K · K^-1 = I", todasInvertibles);

        // ---------------- 4. RSA ----------------
        titulo("4. RSA");
        BigInteger p = BigInteger.valueOf(61), q = BigInteger.valueOf(53);
        BigInteger phi = BigInteger.valueOf(60 * 52);
        BigInteger d = Aritmetica.inversoModular(BigInteger.valueOf(17), phi);
        verificar("ejemplo de libro: d = 17^-1 mod 3120 = 2753", d.intValue() == 2753);
        RSA.Llaves chica = new RSA.Llaves(BigInteger.valueOf(3233), BigInteger.valueOf(17), d, p, q);
        verificar("65^17 mod 3233 = 2790", RSA.cifrarNumero(BigInteger.valueOf(65), chica).intValue() == 2790);
        verificar("2790^2753 mod 3233 = 65 (con TCR)", RSA.descifrarNumero(BigInteger.valueOf(2790), chica).intValue() == 65);
        RSA.Llaves rsa = RSA.generar(1024);
        List<String> v = RSA.validar(rsa);
        verificar("llaves RSA-1024 generadas son válidas", RSA.esValida(rsa));
        RSA.Llaves mala = new RSA.Llaves(rsa.n(), rsa.e(), rsa.d().add(BigInteger.TWO), rsa.p(), rsa.q());
        verificar("detecta d incorrecto", !RSA.esValida(mala));
        if (!RSA.esValida(rsa)) v.forEach(System.out::println);

        // ---------------- 5. Todas las combinaciones ----------------
        titulo("5. Ida y vuelta: Hill/DES/AES × ECB/CBC/CFB y RSA");
        MotorCifrado.Llavero ll = new MotorCifrado.Llavero();
        ll.aes = GestorLlaves.generarAES(256);
        ll.des = GestorLlaves.generarDES();
        ll.hill = GestorLlaves.generarHill(3);
        ll.rsa = rsa;
        int[] longitudes = {0, 1, 2, 3, 7, 8, 15, 16, 17, 127, 1000, 30001};
        for (String alg : MotorCifrado.ALGORITMOS) {
            for (String modo : alg.equals("RSA") ? new String[]{"-"} : MotorCifrado.MODOS) {
                boolean ok = true;
                for (int len : longitudes) {
                    byte[] datos = new byte[len];
                    azar.nextBytes(datos);
                    byte[] c, m;
                    if (alg.equals("RSA")) {
                        c = RSA.cifrar(datos, ll.rsa, null);
                        m = RSA.descifrar(c, len, ll.rsa, null);
                    } else {
                        ModoOperacion mo = ModoOperacion.crear(modo, MotorCifrado.crearCifradorBloque(alg, ll));
                        byte[] vi = new byte[mo.cifrador.getTamBloque()];
                        azar.nextBytes(vi);
                        c = mo.cifrar(datos, vi);
                        m = mo.descifrar(c, vi);
                    }
                    ok &= Arrays.equals(m, datos);
                }
                verificar(String.format("%-4s %-3s con %d longitudes distintas", alg, modo, longitudes.length), ok);
            }
        }
        verificar("DES rechaza llave débil 0101010101010101",
                GestorLlaves.esDebilDES(HEX.parseHex("0101010101010101")));
        verificar("ECB muestra patrón: 100 bloques iguales -> 99 repetidos",
                ImagenUtil.bloquesRepetidos(new ModoECB(aes).cifrar(new byte[1600], null), 16) == 99);
        verificar("CBC oculta patrón: 0 repetidos",
                ImagenUtil.bloquesRepetidos(new ModoCBC(aes).cifrar(new byte[1600], iv), 16) == 0);

        // ---------------- 6. Flujo completo con archivos ----------------
        titulo("6. Imagen -> .cif -> imagen recuperada -> SHA-256");
        File carpeta = new File(System.getProperty("java.io.tmpdir"), "pruebas_cifrado");
        carpeta.mkdirs();
        java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(201, 77,
                java.awt.image.BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < 77; y++) for (int x = 0; x < 201; x++) img.setRGB(x, y, (x < 100 ? 0x2060C0 : 0xF0A020) ^ (y << 3));
        File original = new File(carpeta, "original.bmp");
        javax.imageio.ImageIO.write(img, "bmp", original);
        ImagenUtil.DatosImagen datos = ImagenUtil.cargar(original);
        for (String alg : MotorCifrado.ALGORITMOS) {
            for (String modo : alg.equals("RSA") ? new String[]{"ECB"} : MotorCifrado.MODOS) {
                ArchivoCifrado a = MotorCifrado.cifrar(datos, alg, modo, ll, null);
                File cif = new File(carpeta, "prueba_" + alg + "_" + modo + ".cif");
                a.escribir(cif);
                ArchivoCifrado leido = ArchivoCifrado.leer(cif);
                byte[] rgb = MotorCifrado.descifrar(leido, ll, null);
                File rec = ImagenUtil.guardar(ImagenUtil.desdeBytesRGB(rgb, leido.ancho(), leido.alto()),
                        new File(carpeta, "recuperada_" + alg + "_" + modo + ".png"));
                String h1 = ImagenUtil.sha256Hex(datos.rgb());
                String h2 = ImagenUtil.sha256Hex(ImagenUtil.cargar(rec).rgb());
                verificar(String.format("%-4s %-3s SHA-256 original = recuperada", alg, alg.equals("RSA") ? "-" : modo),
                        h1.equals(h2));
            }
        }
        MotorCifrado.Llavero otra = new MotorCifrado.Llavero();
        otra.aes = GestorLlaves.generarAES(256);
        ArchivoCifrado a = MotorCifrado.cifrar(datos, "AES", "CFB", ll, null);
        byte[] conOtra = MotorCifrado.descifrar(a, otra, null);
        verificar("con otra llave el SHA-256 NO coincide",
                !ImagenUtil.sha256Hex(conOtra).equals(ImagenUtil.sha256Hex(datos.rgb())));

        System.out.println("\n" + pruebas + " pruebas, " + fallas + " fallas");
        System.out.println(fallas == 0 ? "TODAS LAS PRUEBAS PASARON" : "HAY PRUEBAS QUE FALLARON");
        System.exit(fallas == 0 ? 0 : 1);
    }

    static void titulo(String t) {
        System.out.println("\n== " + t + " ==");
    }

    static void verificar(String nombre, boolean ok) {
        pruebas++;
        if (!ok) fallas++;
        System.out.println("  [" + (ok ? "OK" : "FALLA") + "] " + nombre);
    }

    static boolean lanza(Runnable r) {
        try {
            r.run();
            return false;
        } catch (RuntimeException e) {
            return true;
        }
    }
}
