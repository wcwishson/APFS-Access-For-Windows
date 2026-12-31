# APFS Access para Windows

Conecte un disco APFS con formato de Mac a un PC con Windows y ábralo en **Este equipo**, en el Explorador de archivos. En los volúmenes de datos compatibles, puede copiar archivos en ambos sentidos, renombrar carpetas y guardar los cambios directamente en el disco. También puede borrar, redimensionar y comprobar discos, añadir volúmenes y crear instantáneas, de forma parecida a Utilidad de Discos en un Mac.

**[Descargar APFS Access para Windows](https://github.com/wcwishson/APFS-Access-For-Windows/releases/latest)** · Windows 10 u 11 (64 bits) · Gratis

[English](../../README.md) · [العربية](README.ar.md) · [中文](README.zh.md) · [Français](README.fr.md) · [Русский](README.ru.md) · Español

![La ventana de APFS Access: los discos conectados a la izquierda y el disco seleccionado con sus volúmenes a la derecha](../images/window.es.png)

Elija **`APFS.Access.exe`** si quiere el iniciador de un solo archivo. Haga una copia de seguridad de los archivos importantes antes de escribir en un disco. Mire primero el color de estado. Verde significa que puede leer y escribir; amarillo, que solo puede leer los archivos del disco o copiarlos a otro sitio.

¿Lo que quiere es usar un disco de Windows en un Mac? Vea [NTFS Access for macOS](https://github.com/wcwishson/NTFS-Access-for-macOS).

## Inicio rápido

1. Descargue **`APFS.Access.exe`** desde la página de descarga indicada arriba.
2. Haga doble clic en el archivo descargado.
3. Acepte la solicitud de permiso de administrador de Windows para que APFS Access pueda acceder a los discos conectados.
4. Si se lo pide, deje que APFS Access instale WinFsp, el controlador gratuito que muestra los discos en Windows. Después, reinicie Windows una vez.
5. Conecte su disco APFS.
6. Abra **Este equipo** y use la letra de su disco APFS como la de cualquier disco normal de Windows.

Cada vez que lo abre, el iniciador verifica los archivos que incluye, repara automáticamente lo que esté incompleto y abre correctamente la ventana principal y el icono del área de notificación.

## Lo que debería ver

APFS Access le ofrece una ventana principal clara y un icono de acceso rápido en el área de notificación de Windows (cerca del reloj).

- **Discos a la izquierda:** Todos los discos conectados con sus volúmenes, y las imágenes de disco que haya abierto. Haga clic en el símbolo de expulsión junto a un nombre para expulsarlo.
- **Acciones arriba:** **`Comprobar`**, **`Añadir`**, **`Redimensionar`**, **`Borrar`**, **`Renombrar`**, **`Tamaño de cuota`**, **`Instantáneas`**, **`Eliminar`**, **`Montar`** e **`Información`** para el disco o volumen seleccionado. Las acciones que no corresponden a su selección aparecen atenuadas; pase el puntero sobre una de ellas para ver qué debe seleccionar en su lugar. Las acciones que eliminan algo están en rojo y siempre preguntan antes.
- **Detalles a la derecha:** Una barra de uso del espacio y una tarjeta por cada volumen con su estado, su letra de unidad, su espacio libre y el botón que necesita a continuación: **`Abrir`**, **`Montar`** o **`Restaurar el acceso completo`**.
- **Colores de estado de un vistazo:**
  - **Verde:** Listo para leer y escribir con normalidad.
  - **Amarillo:** Solo lectura. Puede ver los archivos del disco y copiarlos a otro sitio.
  - **Naranja:** Montado, con un aviso de estado que quizá quiera revisar.
  - **Azul:** Copiando o terminando de guardar cambios pendientes en archivos.
  - **Rojo:** Requiere su atención o aún no se pudo montar. Haga clic en **`Restaurar el acceso completo`** o **`Buscar de nuevo`**.
  - **Gris:** Iniciándose, inactivo o a la espera de un disco APFS.
- **Imágenes de disco:** Haga clic en **`Abrir imagen encriptada…`** para abrir una imagen de disco APFS protegida con contraseña.
- **Opciones de inicio y apariencia** (el botón del engranaje):
  - **`Iniciar con Windows`** abre APFS Access automáticamente cuando inicia sesión.
  - **`Iniciar minimizado en el área de notificación`** muestra solo el icono del área de notificación cuando APFS Access se inicia junto con Windows. Cuando lo abre usted, la ventana siempre aparece.
  - **`Mostrar consejos`** activa o desactiva las explicaciones breves de los botones y las que aparecen debajo de los cuadros de texto.
  - **`Tema`** permite elegir entre los modos Como Windows, Claro y Oscuro.
  - **`Idioma (Language)`** permite elegir entre inglés, árabe, chino, francés, ruso y español. Al principio sigue el idioma de Windows.
  - **`Buscar actualizaciones`** busca de inmediato una versión más reciente. APFS Access también lo hace por su cuenta una vez por semana.
- **Actualizaciones:** Cuando hay una nueva versión lista, aparece **`Reiniciar para actualizar`** en la parte inferior izquierda de la ventana y en el menú del área de notificación. No se abre ninguna ventana emergente. Con un clic se expulsan los discos de forma segura, se instala la nueva versión, se inicia y los discos vuelven a aparecer.
- **Accesos rápidos del área de notificación:** Al cerrar la ventana principal, APFS Access sigue funcionando en el área de notificación. Haga clic en el icono para volver a abrir la ventana, o clic derecho para expulsar volúmenes, cambiar de tema, instalar una actualización o **`Salir`**.

### En su idioma

APFS Access habla los seis idiomas oficiales de las Naciones Unidas. Usa el idioma de Windows si es uno de ellos, y usted puede elegir otro en cualquier momento: haga clic en el botón del engranaje y después en **`Idioma (Language)`**. La ventana, el menú del área de notificación y los mensajes cambian al instante. Los nombres de sus discos, volúmenes y archivos siempre se quedan como están.

![La misma ventana en árabe, chino, francés y ruso, en claro y en oscuro](../images/languages.png)

## Uso diario

### Acciones habituales en el Explorador de archivos
- **Explorar y abrir:** Abra carpetas, fotos, vídeos y documentos APFS directamente en el Explorador de archivos o en cualquier programa de Windows.
- **Copiar, cortar, pegar y organizar:** Copie archivos desde o hacia los discos de datos APFS compatibles, mueva elementos entre carpetas, renombre archivos, cree carpetas y gestione las descargas sin complicaciones en el Explorador.
- **Letras de unidad personalizadas:** Haga clic en la letra de unidad de un volumen para elegir la que prefiera (por ejemplo, `R:` o `S:`). Si el volumen está montado, APFS Access le pregunta si quiere cambiar la letra ahora o la próxima vez.
- **Expulsar de forma segura y recuperar el acceso:**
  - Haga clic siempre en **`Expulsar`** (o clic derecho en el icono del área de notificación → Expulsar) antes de desconectar un disco USB, para que los cambios pendientes terminen de guardarse correctamente. APFS Access le indica después si ya puede desconectar el disco o qué sigue montado en él.
  - Si expulsó un volumen de forma segura pero dejó el cable conectado, haga clic en **`Montar`** para recuperar solo ese volumen.
  - Si un volumen se quedó bloqueado o pasó por sí solo a solo lectura, aparece **`Restaurar el acceso completo`** en su tarjeta. Esta acción comprueba primero el disco y solo vuelve a activar la escritura cuando es seguro. Si no lo es, el volumen sigue en solo lectura y la tarjeta explica por qué.
  - También puede elegir **`Montar de nuevo en solo lectura`** en el menú de un volumen, y **`Montar de nuevo con acceso de escritura`** para volver atrás.
- **Informes de problemas sin datos privados:** Haga clic en **`Copiar informe de problemas…`** en el menú de configuración. Le muestra el texto completo antes de copiar nada. Se omiten los nombres de discos, volúmenes y archivos, sus identificadores y sus ubicaciones.

### Gestión de discos y volúmenes

Seleccione un disco o volumen a la izquierda y elija arriba:

- **`Redimensionar`:** Haga más grande la parte APFS de un disco, hasta ocupar el disco entero, o más pequeña. Sus archivos se conservan. Agrandarla tarda unos segundos; reducirla puede tardar más si hay que mover archivos para dejar sitio.
- **`Borrar`:** Prepare un disco entero como APFS, con uno o varios volúmenes. Esto elimina todo lo que contiene, así que APFS Access le muestra lo que se perderá y le pide que escriba el nombre del disco.
- **`Añadir`** y **`Eliminar`:** Todos los volúmenes de un disco comparten su espacio, así que añadir uno no requiere planificación.
- **`Renombrar`** un volumen, o darle un **`Tamaño de cuota`** para que no pueda llenar todo el disco.
- **`Instantáneas`:** Congele un volumen tal como está ahora. Más adelante, abra la instantánea y copie archivos desde ella. También se muestran las instantáneas creadas por Time Machine o macOS.
- **`Comprobar`:** Busca daños sin cambiar nada e indica el nombre de los archivos afectados.

![Agrandar un contenedor APFS arrastrando el tirador de un gráfico circular](../images/resize.png)

APFS Access siempre muestra lo que va a ocurrir antes de cambiar un disco. Si un cambio se interrumpe, por ejemplo porque se desconectó el cable, el disco queda como antes o completamente cambiado, nunca a medias. La excepción es **`Borrar`**: si se interrumpe, borre el disco de nuevo. El disco desde el que funciona Windows se muestra, pero bloqueado.

### Discos compatibles y límites actuales
- **Discos APFS normales (distingan o no mayúsculas y minúsculas):** Lectura y escritura completas en el Explorador de archivos.
- **Discos APFS encriptados:** Se abren con su contraseña en **solo lectura**: puede abrir y copiar archivos, pero no cambiarlos. Esto se probó con un volumen de prueba encriptado en un disco USB, todavía no con un disco encriptado en un Mac. Un volumen sin contraseña que comparte disco con uno encriptado aún no se puede abrir. Los **archivos de imagen de disco** encriptados se abren con su contraseña o su clave de recuperación.
- **Instantáneas:** Todavía no se puede devolver un volumen entero al estado de una instantánea; copie desde ella los archivos que necesite. Los volúmenes encriptados no se pueden abrir tal como estaban en una instantánea.
- **Discos Apple Fusion y discos de sistema de macOS:** No compatibles.
- **Reparar los daños** encontrados por **`Comprobar`** todavía no es posible.

## Requisitos

- Windows 10 o Windows 11 (64 bits).
- Permiso de administrador al abrir la aplicación.
- [WinFsp](https://winfsp.dev/rel/) (APFS Access ofrece instalarlo si falta).

## Opciones de descarga

- **Recomendado para la mayoría de los usuarios:** `APFS.Access.exe`. Iniciador de un solo archivo, listo para usar con un clic, con reparación automática al iniciarse y actualizaciones desde la propia aplicación. También puede abrir uno recién descargado mientras funciona una versión anterior: ocupa su lugar por sí solo.
- **Para instalaciones avanzadas o manuales:** `APFSAccess-2.0.1-win-x64-click-run.zip`. Carpeta para extraer con un script de inicio y `README_RUN.txt`.

## Su privacidad

APFS Access nunca envía nada sobre usted ni sobre sus discos. Solo se conecta a Internet para buscar actualizaciones y descargar lo que necesita. Un informe de problemas solo sale de su PC si usted lo copia y lo pega a propósito.

## Notas de seguridad

- El acceso de lectura y escritura a los volúmenes APFS usa comprobaciones de seguridad integradas. Si un disco no supera la verificación o no parece seguro modificarlo, APFS Access protege sus datos manteniéndolo en solo lectura o bloqueado hasta que se resuelva el problema.
- Use siempre **Expulsar** antes de desconectar un disco APFS físico.
- Haga copias de seguridad periódicas de los datos importantes antes de trabajar entre distintos sistemas operativos.
- La gestión de discos (borrar, redimensionar, etc.) se probó en una memoria USB. Los discos internos y los SSD USB aún no se han probado, así que haga antes una copia de seguridad.

## Solución de problemas

- **El disco no aparece:** Confirme que aceptó el permiso de administrador, espere unos segundos, haga clic en **`Buscar de nuevo`**, o desconecte el disco y vuelva a conectarlo.
- **Al expulsar, se indica que el disco está en uso:** El mensaje nombra el programa que aún tiene archivos abiertos. Ciérrelo, o elija expulsar de todos modos si no hay nada que guardar en él.
- **El disco se abrió en solo lectura:** Haga clic en **`Restaurar el acceso completo`** en ese volumen. Si las comprobaciones de seguridad lo mantienen en solo lectura, la tarjeta explica por qué, y usted puede seguir copiando de forma segura los archivos del disco.
- **Aviso de Windows SmartScreen:** En versiones de código abierto sin firmar, haga clic en **Más información** → **Ejecutar de todas formas** si descargó el archivo desde la página Releases de este repositorio.
- **¿Necesita ayuda?** Haga clic en **`Copiar informe de problemas…`** en el menú de configuración y péguelo en [GitHub Issues](https://github.com/wcwishson/APFS-Access-For-Windows/issues). Todo el mundo puede leer lo que se publica allí, así que no añada usted información privada.

Si le gusta APFS Access, una estrella ayuda a otras personas a encontrarlo. **`¿Le gusta la aplicación? Considere darle una estrella`**, en el menú de configuración, le lleva a la página correcta.

---

## Línea de comandos y notas para desarrolladores

Los scripts pueden ejecutar `.\APFS.Access.exe --cli --help` (o `ApfsAccess.Cli.exe` en el ZIP) para ver todos los comandos (`list`, `status`, `mount`, `fix`, `eject`, `quit`, `snapshots`, `verify` y las herramientas de disco). Todo lo que se puede hacer en la ventana tiene su comando, y los comandos nunca traen la ventana al frente. Las respuestas son JSON y siempre están en inglés.

Para compilar la aplicación usted mismo necesita Rust, CMake, las herramientas de compilación de C++ de Visual Studio y WinFsp:

```powershell
pwsh -NoProfile -File .\build\publish.ps1
```

Cómo está construida la aplicación: [docs/architecture.md](../architecture.md).
