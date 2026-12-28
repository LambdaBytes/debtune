# Espiral Debian para la TUI (DA-14)

`src/ui/swirl.txt` es la espiral Debian en braille que la TUI muestra en Overview (disposición
≥100×32) y en Help/About. Se genera aquí a partir del logo oficial; no se dibuja a mano. Los
golden files `tests/fixtures/tui/help-80x24.txt`, `help-100x32.txt` y `overview-100x32.txt` la
reproducen y tienen la misma licencia y atribución.

## Origen

- Fichero: `openlogo-nd.svg` (Debian Open Use Logo, sin el texto «Debian»), copia sin cambios de
  https://www.debian.org/logos/openlogo-nd.svg, descargada el 6-11-2026.
- SHA-256: `89a3ca1a1bc91610edcc637457e7275a159309f4621829b2a0170e28970cac20`.
- Licencia, según https://www.debian.org/logos/ (consultada el 6-11-2026): «The Debian Open Use
  Logo(s) are Copyright (c) 1999 Software in the Public Interest, Inc., and are released under the
  terms of the GNU Lesser General Public License, version 3 or any later version, or, at your
  option, of the Creative Commons Attribution-ShareAlike 3.0 Unported License.»

## El derivado

- Cambio: conversión del SVG a texto braille de 7 filas por 13 columnas con `make-swirl.py`
  (rasterizado con la regla nonzero y sobremuestreo, umbral del 50 % por punto), para una celda de
  terminal 2,25 veces más alta que ancha, la de las fuentes habituales con su interlineado. La
  forma no se retoca.
- Licencia elegida para el derivado: **CC BY-SA 3.0 Unported**
  (https://creativecommons.org/licenses/by-sa/3.0/), una de las dos que ofrece Debian, la pensada
  para obras gráficas. El SVG original sigue bajo su doble licencia.
- Atribución (§4 de CC BY-SA 3.0): autor (Software in the Public Interest, Inc.), título (Debian
  Open Use Logo), URI de origen, URI de la licencia e indicación del cambio. Va en la cabecera de
  `src/ui/swirl.txt` y, en el binario, en la pantalla Help/About, que es donde se distribuye.
- Marca: Debian es una marca registrada de Software in the Public Interest, Inc. La espiral
  identifica el sistema operativo, no a DebTune, que no está respaldado por Debian (01 §2.3).

## Regenerar

```bash
python3 -I tools/swirl/make-swirl.py tools/swirl/openlogo-nd.svg 7 > src/ui/swirl.txt
```

La salida es determinista: si el comando cambia `src/ui/swirl.txt`, el asset versionado no
corresponde a este generador.
