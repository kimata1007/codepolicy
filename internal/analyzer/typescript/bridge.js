const fs = require("node:fs");
const path = require("node:path");
const Module = require("node:module");

function main() {
  const request = JSON.parse(fs.readFileSync(0, "utf8"));
  const root = fs.realpathSync(request.root);
  const requireFromRoot = Module.createRequire(path.join(root, "__codepolicy__.cjs"));
  let ts;
  try {
    const modulePath = requireFromRoot.resolve("typescript");
    ts = require(modulePath);
  } catch (_) {
    throw new Error("TypeScript compiler API is not available locally; install TypeScript 6.0.x or set NODE_PATH");
  }
  if (!/^6\.0\./.test(ts.version)) {
    throw new Error(`unsupported TypeScript compiler API version ${ts.version}; expected 6.0.x`);
  }

  const files = new Map();
  const declarations = [];
  const dependencies = [];
  const diagnostics = [];
  let typeErrors = 0;
  let unresolved = 0;
  let parseErrors = 0;
  const host = ts.createCompilerHost({});
  const canonical = (value) => path.resolve(value);
  const insideRoot = (value) => {
    let resolved = canonical(value);
    try {
      resolved = fs.realpathSync(resolved);
    } catch (_) {
      return false;
    }
    const relative = path.relative(root, resolved);
    return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
  };
  const relative = (value) => path.relative(root, canonical(value)).split(path.sep).join("/");
  const sourceExtension = /\.(?:ts|tsx|mts|cts)$/i;
  const declarationFile = /\.d\.(?:ts|mts|cts)$/i;
  const externalName = (specifier) => `external:${specifier}`;

  for (const configRel of [...request.configs].sort()) {
    const configPath = canonical(path.join(root, configRel));
    const read = ts.readConfigFile(configPath, ts.sys.readFile);
    if (read.error) throw new Error(`could not read TypeScript config ${configRel}`);
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, path.dirname(configPath), {}, configPath);
    for (const diagnostic of parsed.errors) {
      const file = diagnostic.file && insideRoot(diagnostic.file.fileName) ? relative(diagnostic.file.fileName) : configRel;
      diagnostics.push({ code: `tsconfig_${diagnostic.code}`, path: file, line: diagnostic.file ? diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start || 0).line + 1 : 0 });
      parseErrors++;
    }
    const options = { ...parsed.options, noEmit: true, incremental: false, tsBuildInfoFile: undefined };
    const program = ts.createProgram({ rootNames: parsed.fileNames, options, projectReferences: parsed.projectReferences, host });
    const checker = program.getTypeChecker();
    const projectSources = new Set();
    for (const source of program.getSourceFiles()) {
      if (!insideRoot(source.fileName) || !sourceExtension.test(source.fileName) || declarationFile.test(source.fileName)) continue;
      const absolute = canonical(source.fileName);
      if (absolute.split(path.sep).includes("node_modules")) continue;
      projectSources.add(absolute);
    }
    for (const source of program.getSourceFiles()) {
      if (!insideRoot(source.fileName) || !sourceExtension.test(source.fileName) || declarationFile.test(source.fileName)) continue;
      const absolute = canonical(source.fileName);
      if (absolute.split(path.sep).includes("node_modules")) continue;
      const sourcePath = relative(absolute);
      const record = files.get(sourcePath) || { path: sourcePath, config: configRel, line_count: source.getLineAndCharacterOfPosition(source.end).line + 1 };
      files.set(sourcePath, record);

      const visit = (node) => {
        let kind = "";
        if (ts.isFunctionDeclaration(node)) kind = "function";
        else if (ts.isMethodDeclaration(node)) kind = "method";
        else if (ts.isClassDeclaration(node)) kind = "type";
        else if (ts.isInterfaceDeclaration(node)) kind = "interface";
        else if (ts.isTypeAliasDeclaration(node)) kind = "type";
        else if (ts.isEnumDeclaration(node)) kind = "type";
        else if (ts.isVariableDeclaration(node) && node.parent && ts.isVariableDeclarationList(node.parent) && node.parent.parent && ts.isVariableStatement(node.parent.parent)) kind = "variable";
        if (kind && node.name && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))) {
          const symbol = checker.getSymbolAtLocation(node.name);
          let type = "unknown";
          try {
            type = checker.typeToString(checker.getTypeAtLocation(node.name), node.name, ts.TypeFormatFlags.NoTruncation);
          } catch (_) {
            type = "unknown";
          }
          const position = source.getLineAndCharacterOfPosition(node.getStart(source));
          const name = node.name.text;
          const id = `${sourcePath}:${node.getStart(source)}:${kind}:${name}`;
          const modifierTarget = kind === "variable" ? node.parent.parent : node;
          const modifiers = ts.canHaveModifiers(modifierTarget) ? ts.getModifiers(modifierTarget) || [] : [];
          declarations.push({ id, name, kind, file: sourcePath, line: position.line + 1, column: position.character + 1, type, exported: modifiers.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword) || !!(symbol && (symbol.getFlags() & ts.SymbolFlags.ExportValue)) });
        }
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
          const specifier = node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) ? node.moduleSpecifier.text : "";
          if (specifier) {
            const position = source.getLineAndCharacterOfPosition(node.getStart(source));
            const resolved = ts.resolveModuleName(specifier, absolute, options, host).resolvedModule;
            let to = externalName(specifier);
            let resolution = "external";
            if (resolved && insideRoot(resolved.resolvedFileName)) {
              if (projectSources.has(canonical(resolved.resolvedFileName))) {
                to = relative(resolved.resolvedFileName);
                resolution = "exact";
              } else {
                resolution = "unresolved";
                unresolved++;
              }
            } else if (!resolved) {
              resolution = "unresolved";
              unresolved++;
            }
            dependencies.push({ from: sourcePath, to, specifier, file: sourcePath, line: position.line + 1, resolution });
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    for (const diagnostic of ts.getPreEmitDiagnostics(program)) {
      if (diagnostic.category !== ts.DiagnosticCategory.Error) continue;
      typeErrors++;
      const file = diagnostic.file && insideRoot(diagnostic.file.fileName) ? relative(diagnostic.file.fileName) : configRel;
      diagnostics.push({ code: `type_${diagnostic.code}`, path: file, line: diagnostic.file ? diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start || 0).line + 1 : 0 });
    }
  }

  const fileList = [...files.values()].sort((a, b) => a.path.localeCompare(b.path));
  const knownFiles = new Set(fileList.map((file) => file.path));
  for (const dependency of dependencies) {
    if (dependency.resolution === "exact" && !knownFiles.has(dependency.to)) {
      dependency.to = externalName(dependency.specifier);
      dependency.resolution = "unresolved";
      unresolved++;
    }
  }
  dependencies.sort((a, b) => `${a.file}:${a.line}:${a.specifier}`.localeCompare(`${b.file}:${b.line}:${b.specifier}`));
  declarations.sort((a, b) => `${a.file}:${a.line}:${a.column}:${a.name}`.localeCompare(`${b.file}:${b.line}:${b.column}:${b.name}`));
  diagnostics.sort((a, b) => `${a.path}:${a.line}:${a.code}`.localeCompare(`${b.path}:${b.line}:${b.code}`));
  process.stdout.write(JSON.stringify({
    files: fileList,
    declarations,
    dependencies,
    diagnostics,
    syntax_coverage: parseErrors === 0 ? "complete" : "partial",
    types_coverage: typeErrors === 0 ? "complete" : "partial",
    dependencies_coverage: unresolved === 0 ? "complete" : "partial"
  }));
}

try {
  main();
} catch (error) {
  process.stderr.write(String(error && error.message ? error.message : "TypeScript analysis failed"));
  process.exitCode = 1;
}
