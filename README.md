# openbugcve

`save_package_bugs()` descarga los datos del Debian Security Tracker y los guarda
en `package_bugs.json` en el directorio de trabajo actual. `get_open_bugs()` lee
ese archivo y devuelve los paquetes que tienen bugs con estado `open`.

Desde la raíz del proyecto, ejecuta `uv run openbugcve` para mostrar todos los
paquetes con bugs abiertos. Para filtrar por paquete, pasa su nombre, por ejemplo
`uv run openbugcve open-package`. Agrega `update` para descargar y actualizar el
JSON antes de leerlo: `uv run openbugcve update open-package` o
`uv run openbugcve open-package update`. Sin `update`, no se hace ninguna
petición HTTP; el archivo `package_bugs.json` debe existir previamente.