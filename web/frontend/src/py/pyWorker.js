/* Worker que ejecuta en el navegador el Python real del proyecto con Pyodide.
 * Recibe los ficheros .py desde la página, los escribe en un sistema de ficheros
 * virtual con la misma estructura que el repo y llama a web_api.call(nombre, json). */
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.27.2/full/";
let ready = null;

function boot(files) {
  if (!ready) {
    ready = (async () => {
      importScripts(PYODIDE + "pyodide.js");
      const py = await self.loadPyodide({ indexURL: PYODIDE });
      for (const [path, text] of Object.entries(files)) {
        const dir = path.split("/").slice(0, -1).join("/");
        py.FS.mkdirTree(dir);
        py.FS.writeFile(path, text);
      }
      py.runPython("import sys; sys.path.insert(0, '/tfg/web/backend'); import web_api");
      return py;
    })();
  }
  return ready;
}

self.onmessage = async (e) => {
  const { id, files, name, args } = e.data;
  try {
    const py = await boot(files);
    const call = py.globals.get("web_api").call;
    const out = call(name, JSON.stringify(args || {}));
    self.postMessage({ id, result: JSON.parse(out) });
  } catch (err) {
    self.postMessage({ id, result: { ok: false, error: "No se pudo ejecutar Python en el navegador: " + String(err?.message || err) } });
  }
};
