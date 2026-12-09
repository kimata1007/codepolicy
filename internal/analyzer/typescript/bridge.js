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
  const credentialLiterals = [];
  const dependencies = [];
  const calls = [];
  const controlFlowFunctions = [];
  const controlFlowBlocks = [];
  const controlFlowEdges = [];
  const dataFlowValues = new Map();
  const dataFlowEdges = [];
  const semanticOperations = [];
  const semanticOperationNodes = new Map();
  const functionNodesByID = new Map();
  const objectConstructions = [];
  const diagnostics = [];
  const diagnosticKeys = new Set();
  let typeErrors = 0;
  let unresolved = 0;
  let parseErrors = 0;
  let callPartial = false;
  let controlFlowPartial = false;
  let dataFlowPartial = false;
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
    if (relative.split(path.sep).includes("node_modules")) return false;
    return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
  };
  const relative = (value) => path.relative(root, canonical(value)).split(path.sep).join("/");
  const sourceExtension = /\.(?:ts|tsx|mts|cts)$/i;
  const declarationFile = /\.d\.(?:ts|mts|cts)$/i;
  const externalName = (specifier) => `external:${specifier}`;
  const addDiagnostic = (code, feature, sourcePath, line) => {
    const key = `${code}:${sourcePath}:${line}`;
    if (diagnosticKeys.has(key)) return;
    diagnosticKeys.add(key);
    diagnostics.push({ code, feature, path: sourcePath, line });
  };

  const configSettings = [];
  for (const configRel of [...request.configs].sort()) {
    const configPath = canonical(path.join(root, configRel));
    const read = ts.readConfigFile(configPath, ts.sys.readFile);
    if (read.error) throw new Error(`could not read TypeScript config ${configRel}`);
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, path.dirname(configPath), {}, configPath);
    for (const diagnostic of parsed.errors) {
      const file = diagnostic.file && insideRoot(diagnostic.file.fileName) ? relative(diagnostic.file.fileName) : configRel;
      addDiagnostic(`tsconfig_${diagnostic.code}`, "syntax", file, diagnostic.file ? diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start || 0).line + 1 : 0);
      parseErrors++;
    }
    configSettings.push({ config: configRel, configPath, parsed, dir: path.dirname(configPath) });
  }
  configSettings.sort((a, b) => b.dir.length - a.dir.length || a.config.localeCompare(b.config));
  const ownerByFile = new Map();
  for (const entry of configSettings) {
    for (const name of entry.parsed.fileNames) {
      const absolute = canonical(name);
      if (!ownerByFile.has(absolute)) ownerByFile.set(absolute, entry.config);
    }
  }
  const ownerConfig = (file, fallback) => {
    const target = canonical(file);
    if (ownerByFile.has(target)) return ownerByFile.get(target);
    const fallbackSettings = configSettings.find((entry) => entry.config === fallback);
    if (!fallbackSettings) return "";
    const rel = path.relative(fallbackSettings.dir, target);
    return rel === "" || (!rel.startsWith(`..${path.sep}`) && rel !== ".." && !path.isAbsolute(rel)) ? fallback : "";
  };

  for (const configSetting of configSettings) {
    const { config: configRel, configPath, parsed } = configSetting;
    dataFlowPartial = true;
    addDiagnostic("data_flow_aliases_and_path_sensitivity_unmodeled", "data_flow", configRel, 0);
    const options = { ...parsed.options, noEmit: true, incremental: false, tsBuildInfoFile: undefined };
    const program = ts.createProgram({ rootNames: parsed.fileNames, options, projectReferences: parsed.projectReferences, host });
    const checker = program.getTypeChecker();
    const functionNodes = [];
    const functionIDsByNode = new WeakMap();
    const functionIDsBySymbol = new Map();
    const declarationIDsBySymbol = new Map();
    const valuesBySymbol = new Map();
    const returnValuesByFunction = new Map();
    const parametersByFunction = new Map();
    const callTargetsByNode = new WeakMap();
    const constructorIDsByClass = new Map();
    for (const source of program.getSourceFiles()) {
      if (!insideRoot(source.fileName) || !sourceExtension.test(source.fileName) || declarationFile.test(source.fileName)) continue;
      const absolute = canonical(source.fileName);
      if (absolute.split(path.sep).includes("node_modules")) continue;
      if (ownerConfig(absolute, configRel) !== configRel) continue;
      const sourcePath = relative(absolute);
      const record = files.get(sourcePath) || { path: sourcePath, config: configRel, line_count: source.getLineAndCharacterOfPosition(source.end).line + 1 };
      files.set(sourcePath, record);

      const addFunctionNode = (node, id, name, kind, type, line, column, declaredSymbol) => {
        const fn = { node, id, name, kind, file: sourcePath, line, column, isConstructor: ts.isConstructorDeclaration(node) };
        functionNodes.push(fn);
        functionNodesByID.set(id, fn);
        functionIDsByNode.set(node, id);
        const symbol = declaredSymbol || (node.name ? checker.getSymbolAtLocation(node.name) : null);
        if (symbol) functionIDsBySymbol.set(symbol, id);
        return fn;
      };
      const visit = (node) => {
        let kind = "";
        if (ts.isFunctionDeclaration(node)) kind = "function";
        else if (ts.isMethodDeclaration(node)) kind = "method";
        else if (ts.isMethodSignature(node)) kind = "method";
        else if (ts.isConstructorDeclaration(node)) kind = "method";
        else if (ts.isClassDeclaration(node)) kind = "type";
        else if (ts.isInterfaceDeclaration(node)) kind = "interface";
        else if (ts.isTypeAliasDeclaration(node)) kind = "type";
        else if (ts.isEnumDeclaration(node)) kind = "type";
        else if (ts.isVariableDeclaration(node) && node.parent && ts.isVariableDeclarationList(node.parent) && node.parent.parent && ts.isVariableStatement(node.parent.parent)) kind = "variable";
        const callableVariable = kind === "variable" && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer));
        if (callableVariable) kind = "function";
        const isConstructor = ts.isConstructorDeclaration(node);
        if (kind && ((node.name && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))) || isConstructor)) {
          const symbol = isConstructor ? null : checker.getSymbolAtLocation(node.name);
          let type = "unknown";
          try {
            type = checker.typeToString(checker.getTypeAtLocation(node.name), node.name, ts.TypeFormatFlags.NoTruncation);
          } catch (_) {
            type = "unknown";
          }
          const position = source.getLineAndCharacterOfPosition(node.getStart(source));
          const name = isConstructor ? `${node.parent.name ? node.parent.name.text : "class"}.constructor` : node.name.text;
          const id = `${sourcePath}:${node.getStart(source)}:${kind}:${name}`;
          const literalStringInitializer = kind === "variable" && node.initializer && ts.isStringLiteralLike(node.initializer);
          if (literalStringInitializer) type = "string";
          const modifierTarget = (kind === "variable" || callableVariable) ? node.parent.parent : node;
          const modifiers = isConstructor ? [] : (ts.canHaveModifiers(modifierTarget) ? ts.getModifiers(modifierTarget) || [] : []);
          declarations.push({ id, name, kind, file: sourcePath, line: position.line + 1, column: position.character + 1, type, exported: modifiers.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword) || !!(symbol && (symbol.getFlags() & ts.SymbolFlags.ExportValue)) });
          if (literalStringInitializer) {
            const literalPosition = source.getLineAndCharacterOfPosition(node.initializer.getStart(source));
            credentialLiterals.push({
              declaration: id, name, file: sourcePath,
              line: literalPosition.line + 1, column: literalPosition.character + 1
            });
          }
          if (symbol) declarationIDsBySymbol.set(symbol, id);
          if ((kind === "function" || kind === "method") && !ts.isMethodSignature(node)) {
            const fnNode = callableVariable ? node.initializer : node;
            addFunctionNode(fnNode, id, name, kind, type, position.line + 1, position.character + 1, symbol);
            if (isConstructor && node.parent.name) {
              const classSymbol = checker.getSymbolAtLocation(node.parent.name);
              if (classSymbol) constructorIDsByClass.set(classSymbol, id);
            }
          } else if (kind === "type" && ts.isClassDeclaration(node) && symbol) {
            functionIDsBySymbol.set(symbol, id);
          } else if (kind === "variable") {
            const value = { id, function: "", name, kind: "variable", type, file: sourcePath, line: position.line + 1, column: position.character + 1 };
            dataFlowValues.set(id, value);
            if (symbol) valuesBySymbol.set(symbol, id);
          }
        } else if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
          if (!functionIDsByNode.has(node)) {
            const position = source.getLineAndCharacterOfPosition(node.getStart(source));
            const name = `<anonymous@${position.line + 1}:${position.character + 1}>`;
            let type = "unknown";
            try { type = checker.typeToString(checker.getTypeAtLocation(node), node, ts.TypeFormatFlags.NoTruncation); } catch (_) {}
            const id = `${sourcePath}:${node.getStart(source)}:function:anonymous`;
            declarations.push({ id, name, kind: "function", file: sourcePath, line: position.line + 1, column: position.character + 1, type, exported: false });
            addFunctionNode(node, id, name, "function", type, position.line + 1, position.character + 1);
          }
        }
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
          const specifier = node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) ? node.moduleSpecifier.text : "";
          if (specifier) {
            const position = source.getLineAndCharacterOfPosition(node.getStart(source));
            const resolved = ts.resolveModuleName(specifier, absolute, options, host).resolvedModule;
            let to = externalName(specifier);
            let resolution = "external";
            if (resolved && insideRoot(resolved.resolvedFileName)) {
              if (sourceExtension.test(resolved.resolvedFileName) && !declarationFile.test(resolved.resolvedFileName)) {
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

    const isFunctionNode = (node) => ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node);
    const unwrapSymbol = (symbol) => {
      if (symbol && (symbol.flags & ts.SymbolFlags.Alias)) {
        try { return checker.getAliasedSymbol(symbol); } catch (_) { return symbol; }
      }
      return symbol;
    };
    const resolveCall = (node) => {
      let symbol = checker.getSymbolAtLocation(node.expression);
      if (!symbol && ts.isPropertyAccessExpression(node.expression)) symbol = checker.getSymbolAtLocation(node.expression.name);
      symbol = unwrapSymbol(symbol);
      const constructorTarget = symbol && ts.isNewExpression(node) && constructorIDsByClass.get(symbol);
      if (constructorTarget) return { target: constructorTarget, resolution: "exact" };
      const target = symbol && (functionIDsBySymbol.get(symbol) || declarationIDsBySymbol.get(symbol));
      if (target) return { target, resolution: "exact" };
      if (symbol) {
        const internal = (symbol.declarations || []).some((declaration) => insideRoot(declaration.getSourceFile().fileName) && !declarationFile.test(declaration.getSourceFile().fileName));
        return { target: internal ? "" : externalName(symbol.getName()), resolution: internal ? "unknown" : "external" };
      }
      return { target: "", resolution: "unknown" };
    };
    const objectTypeForConstruction = (node) => {
      let type;
      try {
        if (ts.isNewExpression(node)) {
          type = checker.getTypeAtLocation(node);
        } else {
          const signature = checker.getResolvedSignature(node);
          if (!signature) return null;
          type = signature.getReturnType();
        }
      } catch (_) {
        return null;
      }
      if (!type || (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Never))) return null;
      const symbol = unwrapSymbol(type.aliasSymbol || type.getSymbol());
      if (!symbol || !(symbol.declarations || []).some(ts.isClassDeclaration)) return null;
      const declarationID = declarationIDsBySymbol.get(symbol);
      return declarationID ? { id: declarationID, name: symbol.getName() } : null;
    };
    const dispatchMetadata = (node) => {
      if (!ts.isPropertyAccessExpression(node.expression)) return { dispatch_kind: "direct", interface_name: "" };
      const receiverType = checker.getTypeAtLocation(node.expression.expression);
      let receiverSymbol = receiverType.aliasSymbol || receiverType.getSymbol();
      receiverSymbol = unwrapSymbol(receiverSymbol);
      const isInterface = receiverSymbol && (receiverSymbol.declarations || []).some((declaration) => ts.isInterfaceDeclaration(declaration));
      return isInterface
        ? { dispatch_kind: "interface", interface_name: receiverSymbol.getName() }
        : { dispatch_kind: "direct", interface_name: "" };
    };
    const importModuleFor = (symbol) => {
      if (!symbol) return "";
      if (symbol.flags & ts.SymbolFlags.Alias) {
        for (const declaration of symbol.declarations || []) {
          let current = declaration;
          while (current && !ts.isImportDeclaration(current) && !ts.isExportDeclaration(current)) current = current.parent;
          if (current && current.moduleSpecifier && ts.isStringLiteralLike(current.moduleSpecifier)) return current.moduleSpecifier.text;
        }
      }
      for (const declaration of symbol.declarations || []) {
        let parent = declaration.parent;
        while (parent && !ts.isModuleDeclaration(parent)) parent = parent.parent;
        if (parent && ts.isStringLiteralLike(parent.name)) return parent.name.text;
        const filename = declaration.getSourceFile().fileName.replaceAll("\\\\", "/");
        const marker = "/node_modules/";
        const index = filename.lastIndexOf(marker);
        if (index >= 0) {
          const parts = filename.slice(index + marker.length).split("/");
          return parts[0].startsWith("@") ? `${parts[0]}/${parts[1] || ""}` : parts[0];
        }
      }
      return "";
    };
    const jsonSchemaForType = (type, depth = 0, visiting = new Set()) => {
      if (!type || depth > 12 || (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Never))) return null;
      if (type.flags & ts.TypeFlags.StringLike) return { type: "string" };
      if (type.flags & ts.TypeFlags.NumberLike) return { type: "number" };
      if (type.flags & ts.TypeFlags.BooleanLike) return { type: "boolean" };
      if (type.isUnion && type.isUnion()) {
        const members = type.types.map((member) => jsonSchemaForType(member, depth + 1, new Set(visiting)));
        if (members.some((member) => !member) || members.some((member) => JSON.stringify(member) !== JSON.stringify(members[0]))) return null;
        return members[0];
      }
      if (checker.isArrayType(type) || checker.isTupleType(type)) {
        const args = checker.getTypeArguments(type);
        if (!args.length) return null;
        const items = jsonSchemaForType(args[0], depth + 1, visiting);
        return items ? { type: "array", items } : null;
      }
      if (!(type.flags & ts.TypeFlags.Object) || visiting.has(type)) return null;
      visiting.add(type);
      try {
        const properties = {};
        const required = [];
        const members = checker.getPropertiesOfType(type);
        for (const property of members) {
          const declaration = property.valueDeclaration || (property.declarations || [])[0];
          if (!declaration || ![ts.SyntaxKind.PropertySignature, ts.SyntaxKind.PropertyDeclaration, ts.SyntaxKind.PropertyAssignment, ts.SyntaxKind.ShorthandPropertyAssignment].includes(declaration.kind)) return null;
          const propertyType = checker.getTypeOfSymbolAtLocation(property, declaration);
          const schema = jsonSchemaForType(propertyType, depth + 1, visiting);
          if (!schema) return null;
          const name = property.getName();
          properties[name] = schema;
          if (!(property.flags & ts.SymbolFlags.Optional)) required.push(name);
        }
        const indexType = checker.getIndexTypeOfType(type, ts.IndexKind.String);
        if (indexType && members.length === 0) {
          const additional = jsonSchemaForType(indexType, depth + 1, visiting);
          return additional ? { type: "object", additionalProperties: additional } : null;
        }
        required.sort();
        const schema = { type: "object", properties };
        if (required.length) schema.required = required;
        return schema;
      } finally {
        visiting.delete(type);
      }
    };
    const requestBodySchemaForHandler = (handlerNode) => {
      if (!handlerNode) return { schema: null, resolution: "unknown" };
      const handlerType = checker.getTypeAtLocation(handlerNode);
      const signature = checker.getSignaturesOfType(handlerType, ts.SignatureKind.Call)[0];
      if (!signature || !signature.parameters.length) return { schema: null, resolution: "unknown" };
      const requestType = checker.getTypeOfSymbolAtLocation(signature.parameters[0], handlerNode);
      let args = [];
      try { args = checker.getTypeArguments(requestType); } catch (_) {}
      if (args.length < 3 || (args[2].flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown))) return { schema: null, resolution: "unknown" };
      const schema = jsonSchemaForType(args[2]);
      return { schema, resolution: schema ? "exact" : "unsupported" };
    };
    const semanticKind = (node, symbol) => {
      const name = symbol ? symbol.getName() : (ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : ts.isIdentifier(node.expression) ? node.expression.text : "");
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) &&
          ts.isIdentifier(node.expression.expression) && node.expression.expression.text === "AbortSignal" &&
          node.expression.name.text === "timeout") {
        const globalAbortSignal = checker.getSymbolAtLocation(node.expression.expression);
        const isDOMGlobal = globalAbortSignal && (globalAbortSignal.declarations || []).some((declaration) =>
          /[/\\]typescript[/\\]lib[/\\]lib\.dom(?:\.iterable)?\.d\.ts$/i.test(declaration.getSourceFile().fileName));
        if (isDOMGlobal) {
          const milliseconds = node.arguments && node.arguments[0] && ts.isNumericLiteral(node.arguments[0]) ? Number(node.arguments[0].text) : NaN;
          return { kind: "reliability.timeout", module: "global", symbol: "AbortSignal.timeout", duration_ns: Number.isSafeInteger(milliseconds) && milliseconds >= 0 ? milliseconds * 1000000 : 0, duration_resolution: Number.isSafeInteger(milliseconds) && milliseconds >= 0 ? "exact" : "unknown" };
        }
      }
      let module = importModuleFor(symbol);
      if (symbol && (symbol.declarations || []).some((declaration) => /[/\\]typescript[/\\]lib[/\\]lib\.[^/\\]+\.d\.ts$/i.test(declaration.getSourceFile().fileName))) {
        module = "";
      }
      if (!module && ts.isPropertyAccessExpression(node.expression)) {
        const receiverType = checker.getTypeAtLocation(node.expression.expression);
        const receiver = receiverType.aliasSymbol || receiverType.getSymbol();
        module = importModuleFor(receiver);
        if (!module && receiver) {
          for (const declaration of receiver.declarations || []) {
            const filename = declaration.getSourceFile().fileName.replaceAll("\\\\", "/");
            const marker = "/node_modules/";
            const index = filename.lastIndexOf(marker);
            if (index >= 0) {
              const parts = filename.slice(index + marker.length).split("/");
              module = parts[0].startsWith("@") ? `${parts[0]}/${parts[1] || ""}` : parts[0];
              break;
            }
          }
        }
      }
      const baseModule = module.replace(/^node:/, "").split("/")[0];
      if (ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === "process" && (name === "exit" || name === "abort")) {
        let knownNodeProcess = module === "node:process" || module === "process" || module === "@types/node";
        try {
          const receiverType = checker.getTypeAtLocation(node.expression.expression);
          const receiver = receiverType.aliasSymbol || receiverType.getSymbol();
          knownNodeProcess ||= (receiver && (receiver.declarations || []).some((declaration) => /[/\\]node_modules[/\\]@types[/\\]node[/\\]/i.test(declaration.getSourceFile().fileName)));
        } catch (_) {}
        return { kind: "reliability.panic", module: module || "dynamic", symbol: name, resolution: knownNodeProcess ? "exact" : "unknown" };
      }
      if ((module === "p-retry" || module === "async-retry") && node.arguments && node.arguments.length) {
        const callbackIndex = module === "async-retry" ? 1 : 0;
        const optionsIndex = module === "async-retry" ? 0 : 1;
        const callback = node.arguments[callbackIndex];
        let retry_callback = "";
        if (ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) {
          retry_callback = functionIDsByNode.get(callback) || "";
        } else if (ts.isIdentifier(callback)) {
          const callbackSymbol = unwrapSymbol(checker.getSymbolAtLocation(callback));
          retry_callback = callbackSymbol ? functionIDsBySymbol.get(callbackSymbol) || "" : "";
        }
        let retry_limit_resolution = module === "async-retry" ? "unbounded" : "bounded";
        const options = node.arguments[optionsIndex];
        if (options) {
          if (ts.isObjectLiteralExpression(options)) {
            const retries = options.properties.find((property) =>
              (ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) && property.name &&
              (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) && property.name.text === "retries");
            if (retries) {
              const value = ts.isPropertyAssignment(retries) ? retries.initializer : retries.name;
              const infinite = ts.isIdentifier(value) && value.text === "Infinity" ||
                ts.isPropertyAccessExpression(value) && ts.isIdentifier(value.expression) && value.expression.text === "Number" && value.name.text === "POSITIVE_INFINITY";
              retry_limit_resolution = infinite ? "unbounded" : ts.isNumericLiteral(value) ? "bounded" : "unknown";
            } else if (options.properties.some((property) => ts.isSpreadAssignment(property))) {
              retry_limit_resolution = "unknown";
            }
          } else {
            retry_limit_resolution = "unknown";
          }
        }
        return {
          kind: "retry.boundary", module, symbol: name, retry_callback,
          retry_callback_resolution: retry_callback ? "exact" : "unknown", retry_limit_resolution
        };
      }
      if (module === "cockatiel" && name === "execute" && ts.isPropertyAccessExpression(node.expression) && node.arguments && node.arguments.length) {
        const receiverType = checker.getTypeAtLocation(node.expression.expression);
        const receiverSymbol = receiverType.aliasSymbol || receiverType.getSymbol();
        if (receiverSymbol && /circuit.?breaker/i.test(receiverSymbol.getName())) {
          const callback = node.arguments[0];
          let circuit_breaker_callback = "";
          if (ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) {
            circuit_breaker_callback = functionIDsByNode.get(callback) || "";
          } else if (ts.isIdentifier(callback)) {
            const callbackSymbol = unwrapSymbol(checker.getSymbolAtLocation(callback));
            circuit_breaker_callback = callbackSymbol ? functionIDsBySymbol.get(callbackSymbol) || "" : "";
          }
          return {
            kind: "reliability.circuit_breaker", module, symbol: name, circuit_breaker_callback,
            circuit_breaker_callback_resolution: circuit_breaker_callback ? "exact" : "unknown"
          };
        }
      }
      if (module === "async-mutex" && name === "runExclusive") {
        const callback = (node.arguments || []).find((argument) => ts.isArrowFunction(argument) || ts.isFunctionExpression(argument));
        const lock_callback = callback ? functionIDsByNode.get(callback) || "" : "";
        return { kind: "lock.acquire", module, symbol: name, lock_mode: "write", lock_callback, lock_callback_resolution: lock_callback ? "exact" : "unknown" };
      }
      const literal = (value) => ts.isStringLiteralLike(value) ? value.text.trim().toLowerCase() : "";
      const propertyLiteral = (object, key) => {
        if (!object || !ts.isObjectLiteralExpression(object)) return "";
        const property = object.properties.find((item) => (ts.isPropertyAssignment(item) || ts.isShorthandPropertyAssignment(item)) && (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) && item.name.text.toLowerCase() === key);
        return property && ts.isPropertyAssignment(property) && ts.isStringLiteralLike(property.initializer) ? property.initializer.text : "";
      };
      const propertyExpression = (object, key) => {
        if (!object || !ts.isObjectLiteralExpression(object)) return null;
        const property = object.properties.find((item) => (ts.isPropertyAssignment(item) || ts.isShorthandPropertyAssignment(item)) && (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) && item.name.text.toLowerCase() === key);
        if (!property) return null;
        if (ts.isPropertyAssignment(property)) return property.initializer;
        return ts.isShorthandPropertyAssignment(property) ? property.name : null;
      };
      const tlsVerificationConfiguration = () => {
        const constructor = ts.isNewExpression(node);
        const supported = (baseModule === "tls" && name === "connect") ||
          (baseModule === "https" && constructor && name === "Agent") ||
          (baseModule === "https" && !constructor && /^(request|get)$/.test(name.toLowerCase()));
        if (!supported) return null;
        const args = node.arguments || [];
        const optionObjects = args.filter(ts.isObjectLiteralExpression);
        for (const options of optionObjects) {
          const property = options.properties.find((item) =>
            (ts.isPropertyAssignment(item) || ts.isShorthandPropertyAssignment(item)) &&
            (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) &&
            item.name.text === "rejectUnauthorized");
          const hasSpread = options.properties.some(ts.isSpreadAssignment);
          if (property) {
            if (!ts.isPropertyAssignment(property) || hasSpread) return { enabled: false, setting_resolution: "unknown" };
            if (property.initializer.kind === ts.SyntaxKind.FalseKeyword) return { enabled: true, setting_resolution: "exact" };
            if (property.initializer.kind === ts.SyntaxKind.TrueKeyword) return { enabled: false, setting_resolution: "exact" };
            return { enabled: false, setting_resolution: "unknown" };
          }
          if (hasSpread) return { enabled: false, setting_resolution: "unknown" };
        }
        for (const argument of args) {
          try {
            const type = checker.getTypeAtLocation(argument);
            if (checker.getPropertiesOfType(type).some((property) => property.getName() === "rejectUnauthorized")) {
              return { enabled: false, setting_resolution: "unknown" };
            }
          } catch (_) {}
        }
        return null;
      };
      const tlsConfiguration = tlsVerificationConfiguration();
      if (tlsConfiguration) return { kind: "security.tls_certificate_verification", module, symbol: name, ...tlsConfiguration };
      const requestMetadata = () => {
        const options = node.arguments && node.arguments[1];
        const timeoutOption = propertyExpression(options, "timeout");
        const signalOption = propertyExpression(options, "signal");
        const cancellationForSignal = (expression, seen = new Set()) => {
          if (!expression) return "absent";
          if (ts.isCallExpression(expression) && ts.isPropertyAccessExpression(expression.expression) &&
              ts.isIdentifier(expression.expression.expression) && expression.expression.expression.text === "AbortSignal" &&
              expression.expression.name.text === "timeout") return "exact";
          if (ts.isIdentifier(expression)) {
            const signalType = checker.getTypeAtLocation(expression);
            const signalSymbol = signalType.aliasSymbol || signalType.getSymbol();
            if (signalSymbol && signalSymbol.getName() === "AbortSignal") return "exact";
            const symbol = unwrapSymbol(checker.getSymbolAtLocation(expression));
            const declaration = symbol && (symbol.valueDeclaration || (symbol.declarations || []).find(ts.isVariableDeclaration));
            if (declaration && declaration.initializer && !seen.has(symbol)) {
              seen.add(symbol);
              return cancellationForSignal(declaration.initializer, seen);
            }
          }
          return "unknown";
        };
        let cancellationResolution = "absent";
        if (signalOption) cancellationResolution = cancellationForSignal(signalOption);
        else if ((options && !ts.isObjectLiteralExpression(options)) || (options && options.properties.some(ts.isSpreadAssignment))) cancellationResolution = "unknown";
        const timeoutForSignal = (expression, seen = new Set()) => {
          if (!expression) return { request_timeout_ns: 0, request_timeout_resolution: "absent" };
          if (ts.isCallExpression(expression) && ts.isPropertyAccessExpression(expression.expression) &&
              ts.isIdentifier(expression.expression.expression) && expression.expression.expression.text === "AbortSignal" &&
              expression.expression.name.text === "timeout") {
            const milliseconds = expression.arguments[0] && ts.isNumericLiteral(expression.arguments[0]) ? Number(expression.arguments[0].text) : NaN;
            return Number.isSafeInteger(milliseconds) && milliseconds >= 0
              ? { request_timeout_ns: milliseconds * 1000000, request_timeout_resolution: "exact" }
              : { request_timeout_ns: 0, request_timeout_resolution: "unknown" };
          }
          if (ts.isIdentifier(expression)) {
            const symbol = unwrapSymbol(checker.getSymbolAtLocation(expression));
            const declaration = symbol && (symbol.valueDeclaration || (symbol.declarations || []).find(ts.isVariableDeclaration));
            if (declaration && declaration.initializer && !seen.has(symbol)) {
              seen.add(symbol);
              return timeoutForSignal(declaration.initializer, seen);
            }
          }
          return { request_timeout_ns: 0, request_timeout_resolution: "unknown" };
        };
        let timeout = { request_timeout_ns: 0, request_timeout_resolution: "absent" };
        if (timeoutOption) {
          const milliseconds = ts.isNumericLiteral(timeoutOption) ? Number(timeoutOption.text) : NaN;
          timeout = Number.isSafeInteger(milliseconds) && milliseconds >= 0
            ? { request_timeout_ns: milliseconds * 1000000, request_timeout_resolution: "exact" }
            : { request_timeout_ns: 0, request_timeout_resolution: "unknown" };
        } else if (signalOption) {
          timeout = timeoutForSignal(signalOption);
        } else if (options && !ts.isObjectLiteralExpression(options)) {
          timeout = { request_timeout_ns: 0, request_timeout_resolution: "unknown" };
        } else if (options && options.properties.some(ts.isSpreadAssignment)) {
          timeout = { request_timeout_ns: 0, request_timeout_resolution: "unknown" };
        }
        const rawURL = node.arguments && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0]) ? node.arguments[0].text : propertyLiteral(options, "url");
        const methodName = /^(get|post|put|patch|delete|head)$/.test(name.toLowerCase()) ? name.toUpperCase() : "";
        const hasMethodOption = options && ts.isObjectLiteralExpression(options) && options.properties.some((item) => (ts.isPropertyAssignment(item) || ts.isShorthandPropertyAssignment(item)) && (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) && item.name.text.toLowerCase() === "method");
        const methodDefault = name.toLowerCase() === "fetch" && (!options || ts.isObjectLiteralExpression(options)) && !hasMethodOption ? "GET" : "";
        const requestMethod = methodName || propertyLiteral(options, "method").toUpperCase() || methodDefault;
        let destination = "";
        let destinationResolution = "unknown";
        let requestScheme = "";
        let requestSchemeResolution = "unknown";
        if (rawURL) {
          try {
            const parsed = new URL(rawURL);
            if (parsed.protocol === "http:" || parsed.protocol === "https:") {
              destination = parsed.hostname.toLowerCase();
              destinationResolution = "exact";
              requestScheme = parsed.protocol.slice(0, -1).toLowerCase();
              requestSchemeResolution = "exact";
            }
          } catch (_) {}
        }
        return {
          destination, destination_resolution: destinationResolution,
          request_scheme: requestScheme, request_scheme_resolution: requestSchemeResolution,
          request_method: requestMethod, request_resolution: requestMethod ? "exact" : "unknown",
          cancellation_resolution: cancellationResolution,
          ...timeout
        };
      };
      const resourceMetadata = () => {
        const value = node.arguments && node.arguments[0];
        const resourcePath = value && ts.isStringLiteralLike(value) ? value.text : "";
        return { resource_path: resourcePath, resource_resolution: resourcePath ? "exact" : "unknown" };
      };
      if ((module === "@types/express" || module === "@types/express-serve-static-core" || module === "express") && name === "json" && node.arguments && node.arguments.length) {
        const schema = jsonSchemaForType(checker.getTypeAtLocation(node.arguments[0]));
        let response_status = 0;
        let response_status_resolution = "absent";
        const receiver = ts.isPropertyAccessExpression(node.expression) ? node.expression.expression : null;
        if (receiver && ts.isCallExpression(receiver) && ts.isPropertyAccessExpression(receiver.expression) && receiver.expression.name.text.toLowerCase() === "status") {
          const statusArgument = receiver.arguments && receiver.arguments[0];
          if (statusArgument && ts.isNumericLiteral(statusArgument)) {
            response_status = Number(statusArgument.text);
            response_status_resolution = Number.isInteger(response_status) && response_status >= 100 && response_status <= 599 ? "exact" : "unsupported";
          } else {
            response_status_resolution = "unknown";
          }
        }
        return {
          kind: "api.response", module, symbol: name,
          response_schema: schema, response_schema_resolution: schema ? "exact" : "unsupported",
          response_status, response_status_resolution
        };
      }
      if (["express", "@types/express", "@types/express-serve-static-core"].includes(module) && /^(get|post|put|patch|delete|head|options|all)$/.test(name.toLowerCase()) && (node.arguments || []).length >= 2) {
        const routePath = node.arguments[0] && ts.isStringLiteralLike(node.arguments[0]) ? node.arguments[0].text : "";
        const handlerNode = node.arguments[1];
        const handlerSymbol = handlerNode && ts.isIdentifier(handlerNode) ? unwrapSymbol(checker.getSymbolAtLocation(handlerNode)) : null;
        const handler = handlerNode && (ts.isArrowFunction(handlerNode) || ts.isFunctionExpression(handlerNode))
          ? functionIDsByNode.get(handlerNode) || ""
          : (handlerSymbol ? functionIDsBySymbol.get(handlerSymbol) || "" : "");
        const requestSchema = requestBodySchemaForHandler(handlerNode);
        return {
          kind: "api.route", module, symbol: name, request_method: name.toUpperCase(),
          request_resolution: routePath ? "exact" : "unknown", request_path: routePath, handler,
          request_schema: requestSchema.schema, request_schema_resolution: requestSchema.resolution
        };
      }
      if (ts.isIdentifier(node.expression) && node.expression.text === "fetch") {
        const directSymbol = checker.getSymbolAtLocation(node.expression);
        const importedFetch = directSymbol && (directSymbol.flags & ts.SymbolFlags.Alias) !== 0;
        const declarations = symbol ? (symbol.declarations || []) : [];
        const globalFetch = !importedFetch && declarations.every((declaration) =>
          !insideRoot(declaration.getSourceFile().fileName) || declarationFile.test(declaration.getSourceFile().fileName));
        if (globalFetch) return { kind: "network.request", module: "global", symbol: "fetch", ...requestMetadata() };
      }
      if (ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === "console") {
        const consoleSymbol = checker.getSymbolAtLocation(node.expression.expression);
        const isLocalShadow = consoleSymbol && (consoleSymbol.declarations || []).some((declaration) => insideRoot(declaration.getSourceFile().fileName));
        if (!isLocalShadow) return { kind: "log.write", module: "global", symbol: `console.${node.expression.name.text}` };
      }
      if (["axios", "got", "undici"].includes(baseModule) && ["request", "get", "post", "put", "patch", "delete", "head"].includes(name.toLowerCase())) return { kind: "network.request", module, symbol: name, ...requestMetadata() };
      if (["node:fs", "node:fs/promises", "fs", "fs/promises"].includes(module)) {
        if (/^(open|openSync|createReadStream|createWriteStream)$/.test(name)) return { kind: "resource.acquire", module, symbol: name, ...resourceMetadata() };
        if (/^(close|destroy)$/.test(name)) return { kind: "resource.release", module, symbol: name };
        if (/^(readFile|readFileSync|readdir|readdirSync|stat|statSync)$/.test(name)) return { kind: "file.read", module, symbol: name, ...resourceMetadata() };
        if (/^(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)$/.test(name)) return { kind: "file.write", module, symbol: name, ...resourceMetadata() };
        if (/^(rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)$/.test(name)) return { kind: "file.delete", module, symbol: name, ...resourceMetadata() };
      }
      if (["node:child_process", "child_process"].includes(module) && /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/.test(name)) return { kind: "process.exec", module, symbol: name };
      if (baseModule === "pg" && name === "connect") return { kind: "database.connection.acquire", module, symbol: name };
      if (baseModule === "pg" && name === "release") return { kind: "database.connection.release", module, symbol: name };
      if (["pg", "mysql", "mysql2", "sequelize", "knex"].includes(baseModule) && /^(query|execute|raw)$/.test(name)) {
        const queryArgument = node.arguments && node.arguments.length ? node.arguments[0] : null;
        const timeoutOptions = queryArgument && ts.isObjectLiteralExpression(queryArgument)
          ? queryArgument
          : node.arguments && node.arguments[1] && ts.isObjectLiteralExpression(node.arguments[1])
            ? node.arguments[1] : null;
        const databaseTimeoutOption = ["query_timeout", "statement_timeout", "timeout"]
          .map((key) => propertyExpression(timeoutOptions, key)).find(Boolean);
        const databaseSignalOption = propertyExpression(timeoutOptions, "signal");
        let databaseCancellationResolution = "absent";
        if (databaseSignalOption) {
          if (ts.isCallExpression(databaseSignalOption) && ts.isPropertyAccessExpression(databaseSignalOption.expression) &&
              ts.isIdentifier(databaseSignalOption.expression.expression) && databaseSignalOption.expression.expression.text === "AbortSignal" &&
              databaseSignalOption.expression.name.text === "timeout") {
            databaseCancellationResolution = "exact";
          } else if (ts.isIdentifier(databaseSignalOption)) {
            const signalType = checker.getTypeAtLocation(databaseSignalOption);
            const signalSymbol = signalType.aliasSymbol || signalType.getSymbol();
            databaseCancellationResolution = signalSymbol && signalSymbol.getName() === "AbortSignal" ? "exact" : "unknown";
          } else {
            databaseCancellationResolution = "unknown";
          }
        } else if ((timeoutOptions && timeoutOptions.properties.some(ts.isSpreadAssignment)) ||
                   (node.arguments && node.arguments.length > 1 && !ts.isObjectLiteralExpression(node.arguments[1]))) {
          databaseCancellationResolution = "unknown";
        }
        let databaseTimeout = { database_timeout_ns: 0, database_timeout_resolution: "absent" };
        if (databaseTimeoutOption) {
          const milliseconds = ts.isNumericLiteral(databaseTimeoutOption) ? Number(databaseTimeoutOption.text) :
            ts.isPrefixUnaryExpression(databaseTimeoutOption) && databaseTimeoutOption.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(databaseTimeoutOption.operand)
              ? -Number(databaseTimeoutOption.operand.text) : NaN;
          databaseTimeout = Number.isSafeInteger(milliseconds)
            ? { database_timeout_ns: milliseconds * 1000000, database_timeout_resolution: "exact" }
            : { database_timeout_ns: 0, database_timeout_resolution: "unknown" };
        } else if ((timeoutOptions && timeoutOptions.properties.some(ts.isSpreadAssignment)) ||
                   (node.arguments && node.arguments.length > 1 && !ts.isObjectLiteralExpression(node.arguments[1]))) {
          databaseTimeout = { database_timeout_ns: 0, database_timeout_resolution: "unknown" };
        }
        const sql = queryArgument && ts.isStringLiteralLike(queryArgument) ? queryArgument.text.trim() : "";
        if (/^(begin|start transaction)\b/i.test(sql)) return { kind: "transaction.begin", module, symbol: name };
        if (/^commit\b/i.test(sql)) return { kind: "transaction.commit", module, symbol: name };
        if (/^rollback\b/i.test(sql)) return { kind: "transaction.rollback", module, symbol: name };
        const queryEffectKnown = Boolean(queryArgument && ts.isStringLiteralLike(queryArgument));
        const operation = !queryEffectKnown ? "database.query" : /^(select|show|describe|explain)\b/i.test(sql) ? "database.read" : /^(insert|update|delete|replace|create|alter|drop|truncate)\b/i.test(sql) ? "database.write" : "database.query";
        let database_table = "";
        let database_table_resolution = "unknown";
        const tableMatch = sql.match(/^\s*(?:select\b[\s\S]*?\bfrom|insert\b[\s\S]*?\binto|replace\b[\s\S]*?\binto|update|delete\b[\s\S]*?\bfrom|(?:create|alter|drop)\b[\s\S]*?\btable)\s+([`"\[]?[\w.]+[`"\]]?)/i);
        if (tableMatch) {
          const prefix = sql.slice(0, tableMatch.index + tableMatch[0].lastIndexOf(tableMatch[1]));
          if (!prefix.includes("(")) {
            database_table = tableMatch[1].replace(/^[`"\[]|[`"\]]$/g, "").split(".").pop();
            database_table_resolution = database_table ? "exact" : "unsupported";
          } else {
            database_table_resolution = "unsupported";
          }
        } else if (sql) {
          database_table_resolution = "unsupported";
        }
        const database_query_inputs = node.arguments && node.arguments.length ? directValueIDsForExpression(node.arguments[0]) : [];
        const database_query_resolution = queryArgument && ts.isStringLiteralLike(queryArgument) ? "literal" : database_query_inputs.length ? "dynamic" : "unknown";
        return { kind: operation, module, symbol: name, database_table, database_table_resolution, database_query_inputs, database_query_resolution, cancellation_resolution: databaseCancellationResolution, ...databaseTimeout };
      }
      if (baseModule === "@prisma/client") {
        if (/^(findUnique|findFirst|findMany|count|aggregate|groupBy)$/.test(name)) return { kind: "database.read", module, symbol: name };
        if (/^(create|createMany|update|updateMany|upsert|delete|deleteMany)$/.test(name)) return { kind: "database.write", module, symbol: name };
      }
      if (["redis", "ioredis", "@redis/client"].includes(baseModule)) {
        if (/^(get|mget|hget|hgetall|smembers|exists)$/.test(name.toLowerCase())) return { kind: "cache.read", module, symbol: name };
        if (/^(set|mset|hset|sadd|del|unlink|expire)$/.test(name.toLowerCase())) return { kind: "cache.write", module, symbol: name };
      }
      if (!module && ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === "AbortSignal" && name === "timeout") {
        const milliseconds = node.arguments && node.arguments[0] && ts.isNumericLiteral(node.arguments[0]) ? Number(node.arguments[0].text) : NaN;
        return { kind: "reliability.timeout", module: "global", symbol: "AbortSignal.timeout", duration_ns: Number.isSafeInteger(milliseconds) && milliseconds >= 0 ? milliseconds * 1000000 : 0, duration_resolution: Number.isSafeInteger(milliseconds) && milliseconds >= 0 ? "exact" : "unknown" };
      }
      if ((module === "@opentelemetry/api" || module.startsWith("@opentelemetry/api/")) && /^(startSpan|startActiveSpan|recordException|addEvent|setStatus|end)$/.test(name)) return { kind: "observability.trace", module, symbol: name };
      if (["console", "winston", "pino", "bunyan"].some((candidate) => module === candidate || module.startsWith(`${candidate}/`)) && /^(debug|info|warn|error|log|trace)$/.test(name.toLowerCase())) return { kind: "log.write", module, symbol: name };
      return null;
    };
    for (const fn of functionNodes) {
      const params = [];
      for (let index = 0; index < (fn.node.parameters || []).length; index++) {
        const parameter = fn.node.parameters[index];
        if (!ts.isIdentifier(parameter.name)) {
          dataFlowPartial = true;
          addDiagnostic("data_flow_destructured_parameter", "data_flow", fn.file, fn.line);
          params.push("");
          continue;
        }
        const symbol = checker.getSymbolAtLocation(parameter.name);
        const parameterSource = parameter.name.getSourceFile();
        const parameterPosition = parameterSource.getLineAndCharacterOfPosition(parameter.name.getStart(parameterSource));
        let type = "unknown";
        try { type = checker.typeToString(checker.getTypeAtLocation(parameter.name), parameter.name, ts.TypeFormatFlags.NoTruncation); } catch (_) {}
        const id = `${fn.id}#parameter:${index}`;
        dataFlowValues.set(id, { id, function: fn.id, name: parameter.name.text, kind: "parameter", type, file: insideRoot(parameterSource.fileName) ? relative(parameterSource.fileName) : fn.file, line: parameterPosition.line + 1, column: parameterPosition.character + 1 });
        if (symbol) valuesBySymbol.set(symbol, id);
        params.push(id);
      }
      parametersByFunction.set(fn.id, params);
      if (!fn.isConstructor) {
        const returnID = `${fn.id}#return`;
        dataFlowValues.set(returnID, { id: returnID, function: fn.id, name: "return", kind: "return", type: "unknown", file: fn.file, line: fn.line, column: fn.column });
        returnValuesByFunction.set(fn.id, returnID);
      }
    }

    const valueIDForExpression = (expression) => {
      while (expression && ts.isParenthesizedExpression(expression)) expression = expression.expression;
      if (expression && ts.isAwaitExpression(expression)) expression = expression.expression;
      if (expression && ts.isIdentifier(expression)) {
        const symbol = unwrapSymbol(checker.getSymbolAtLocation(expression));
        return symbol ? valuesBySymbol.get(symbol) || "" : "";
      }
      return "";
    };
    const directValueIDsForExpression = (expression) => {
      const values = new Set();
      const collect = (node) => {
        while (node && ts.isParenthesizedExpression(node)) node = node.expression;
        if (!node) return;
        const directValue = valueIDForExpression(node);
        if (directValue) {
          values.add(directValue);
          return;
        }
        if (ts.isArrayLiteralExpression(node)) {
          for (const element of node.elements) {
            if (!ts.isSpreadElement(element)) collect(element);
          }
          return;
        }
        if (ts.isObjectLiteralExpression(node)) {
          for (const property of node.properties) {
            if (ts.isPropertyAssignment(property)) collect(property.initializer);
            else if (ts.isShorthandPropertyAssignment(property)) collect(property.name);
          }
          return;
        }
        if (ts.isTemplateExpression(node)) {
          for (const span of node.templateSpans) collect(span.expression);
          return;
        }
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
          collect(node.left);
          collect(node.right);
        }
      };
      collect(expression);
      return [...values];
    };
    const addDataFlow = (from, to, kind) => {
      if (!from || !to) return;
      dataFlowEdges.push({ from, to, kind, certainty: "exact" });
    };
    const connectExpression = (expression, targetID, kind) => {
      if (!expression || !targetID) return;
      const sourceID = valueIDForExpression(expression);
      if (sourceID) {
        addDataFlow(sourceID, targetID, kind);
        return;
      }
      if (ts.isCallExpression(expression) || ts.isNewExpression(expression)) {
        const target = callTargetsByNode.get(expression) || resolveCall(expression);
        if (target.resolution === "exact") {
          const returnID = returnValuesByFunction.get(target.target);
          if (returnID) addDataFlow(returnID, targetID, "call.return");
          else dataFlowPartial = true;
          return;
        }
      }
      dataFlowPartial = true;
    };

    const cfgBlockIDs = new Set();
    const controlFlowBlockByStatement = new WeakMap();
    const addControlBlock = (id, functionID, kind, file, line) => {
      if (!cfgBlockIDs.has(id)) {
        cfgBlockIDs.add(id);
        controlFlowBlocks.push({ id, function: functionID, kind, file, line });
      }
      return id;
    };
    const cfgEdges = new Set();
    const addControlEdge = (from, to, kind, condition = "") => {
      if (!from || !to) return;
      const key = `${from}\u0000${to}\u0000${kind}\u0000${condition}`;
      if (cfgEdges.has(key)) return;
      cfgEdges.add(key);
      controlFlowEdges.push({ from, to, kind, condition });
    };
    for (const fn of functionNodes) {
      if (!fn.node.body) continue;
      const entry = `${fn.id}#cfg:entry`;
      const exit = `${fn.id}#cfg:exit`;
      addControlBlock(entry, fn.id, "entry", fn.file, fn.line);
      addControlBlock(exit, fn.id, "exit", fn.file, fn.line);
      controlFlowFunctions.push({ id: fn.id, entry_block: entry, exit_block: exit });
      const blockFor = (statement, kind) => {
        const position = statement ? fn.node.getSourceFile().getLineAndCharacterOfPosition(statement.getStart(fn.node.getSourceFile())) : { line: fn.line - 1 };
        const line = position.line + 1;
        const start = statement ? statement.getStart(fn.node.getSourceFile()) : 0;
        const id = addControlBlock(`${fn.id}#cfg:${start}:${kind}`, fn.id, kind, fn.file, line);
        controlFlowBlockByStatement.set(statement, id);
        return id;
      };
      const controlBlockForNode = (node) => {
        for (let current = node; current && current !== body; current = current.parent) {
          if (ts.isStatement(current)) return controlFlowBlockByStatement.get(current) || "";
        }
        return "";
      };
      const buildStatements = (statements, next) => {
        let current = next;
        for (let index = statements.length - 1; index >= 0; index--) current = buildStatement(statements[index], current);
        return current;
      };
      const buildStatement = (statement, next) => {
        if (ts.isBlock(statement)) return buildStatements(statement.statements, next);
        if (ts.isIfStatement(statement)) {
          const branch = blockFor(statement, "branch");
          const thenEntry = buildStatement(statement.thenStatement, next);
          const elseEntry = statement.elseStatement ? buildStatement(statement.elseStatement, next) : next;
          addControlEdge(branch, thenEntry, "branch", "true");
          addControlEdge(branch, elseEntry, "branch", "false");
          return branch;
        }
        if (ts.isWhileStatement(statement) || ts.isForStatement(statement) || ts.isForInStatement(statement) || ts.isForOfStatement(statement)) {
          const loop = blockFor(statement, "loop");
          const body = buildStatement(statement.statement, loop);
          addControlEdge(loop, body, "loop", "true");
          const hasCondition = !ts.isForStatement(statement) || !!statement.condition;
          if (hasCondition || ts.isForInStatement(statement) || ts.isForOfStatement(statement)) addControlEdge(loop, next, "loop", "false");
          return loop;
        }
        if (ts.isDoStatement(statement)) {
          const condition = blockFor(statement, "loop_condition");
          const body = buildStatement(statement.statement, condition);
          addControlEdge(condition, body, "loop", "true");
          addControlEdge(condition, next, "loop", "false");
          return body;
        }
        if (ts.isReturnStatement(statement)) {
          const block = blockFor(statement, "return");
          addControlEdge(block, exit, "return");
          return block;
        }
        if (ts.isThrowStatement(statement)) {
          const block = blockFor(statement, "throw");
          addControlEdge(block, exit, "throw");
          controlFlowPartial = true;
          addDiagnostic("control_flow_exception_edges_unmodeled", "control_flow", fn.file, fn.line);
          return block;
        }
        if (ts.isSwitchStatement(statement) || ts.isTryStatement(statement) || ts.isBreakStatement(statement) || ts.isContinueStatement(statement) || ts.isLabeledStatement(statement)) {
          const block = blockFor(statement, "unsupported_control");
          addControlEdge(block, next, "unsupported");
          controlFlowPartial = true;
          addDiagnostic("control_flow_construct_unmodeled", "control_flow", fn.file, fn.line);
          return block;
        }
        const block = blockFor(statement, "statement");
        addControlEdge(block, next, "next");
        return block;
      };
      const body = fn.node.body;
      const bodyEntry = ts.isBlock(body) ? buildStatements(body.statements, exit) : blockFor(body, "expression");
      if (!ts.isBlock(body)) addControlEdge(bodyEntry, exit, "return");
      addControlEdge(entry, bodyEntry || exit, "entry");

      const returnID = returnValuesByFunction.get(fn.id);
      const validationGuard = (callNode, signature) => {
        let ifStatement = null;
        for (let current = callNode.parent; current && current !== body; current = current.parent) {
          if (ts.isIfStatement(current)) { ifStatement = current; break; }
          if (ts.isFunctionNode && ts.isFunctionNode(current)) break;
        }
        if (!ifStatement) return { guard_resolution: "absent", guard_success_branch: "" };
        let containsCall = false;
        for (let current = callNode; current; current = current.parent) {
          if (current === ifStatement.expression) { containsCall = true; break; }
          if (current === ifStatement) break;
        }
        if (!containsCall) return { guard_resolution: "unknown", guard_success_branch: "" };
        let condition = ifStatement.expression;
        let negated = false;
        while (condition && (ts.isParenthesizedExpression(condition) || ts.isPrefixUnaryExpression(condition) && condition.operator === ts.SyntaxKind.ExclamationToken)) {
          if (ts.isPrefixUnaryExpression(condition)) negated = !negated;
          condition = ts.isParenthesizedExpression(condition) ? condition.expression : condition.operand;
        }
        if (condition !== callNode || !signature) return { guard_resolution: "unknown", guard_success_branch: "" };
        try {
          if (checker.typeToString(signature.getReturnType()) !== "boolean") return { guard_resolution: "unknown", guard_success_branch: "" };
        } catch (_) {
          return { guard_resolution: "unknown", guard_success_branch: "" };
        }
        return { guard_resolution: "exact", guard_success_branch: negated ? "false" : "true" };
      };
      const appendDomainStateWrite = (expression, target) => {
        const property = ts.isPropertyAccessExpression(target);
        const element = ts.isElementAccessExpression(target);
        if (!property && !element) return;
        let fieldSymbol = null;
        try {
          if (property) fieldSymbol = checker.getSymbolAtLocation(target.name);
          else if (target.argumentExpression && ts.isStringLiteralLike(target.argumentExpression)) {
            fieldSymbol = checker.getPropertyOfType(checker.getTypeAtLocation(target.expression), target.argumentExpression.text);
          }
        } catch (_) {}
        let ownerType = "";
        if (fieldSymbol) {
          for (const declaration of fieldSymbol.declarations || []) {
            const parent = declaration.parent;
            if ((ts.isClassDeclaration(parent) || ts.isInterfaceDeclaration(parent)) && parent.name) {
              ownerType = parent.name.text;
              break;
            }
          }
        }
        if (!ownerType) {
          try {
            const receiverType = checker.getTypeAtLocation(target.expression);
            const ownerSymbol = receiverType.aliasSymbol || receiverType.getSymbol();
            if (ownerSymbol && ownerSymbol.flags & ts.SymbolFlags.Class) ownerType = ownerSymbol.getName();
          } catch (_) {}
        }
        const field = fieldSymbol ? fieldSymbol.getName() :
          (element && target.argumentExpression && ts.isStringLiteralLike(target.argumentExpression) ? target.argumentExpression.text : "");
        const position = expression.getSourceFile().getLineAndCharacterOfPosition(expression.getStart(expression.getSourceFile()));
        const input = ts.isBinaryExpression(expression) ? valueIDForExpression(expression.right) : "";
        semanticOperations.push({
          kind: "domain.state_write", caller: fn.id, target: "", module: "", symbol: "",
          resolution: "exact", owner_type: ownerType,
          owner_type_resolution: ownerType ? "exact" : "unknown",
          field, writer: fn.name, input_values: input ? [input] : [],
          control_flow_block: controlBlockForNode(expression),
          file: fn.file, line: position.line + 1, column: position.character + 1,
        });
      };
      const activeRetryLoops = [];
      const subtreeHas = (root, predicate) => {
        let found = false;
        const visit = (current) => {
          if (!current || found || current !== root && isFunctionNode(current)) return;
          if (predicate(current)) {
            found = true;
            return;
          }
          ts.forEachChild(current, visit);
        };
        visit(root);
        return found;
      };
      const isRetryErrorCondition = (expression) => subtreeHas(expression, (current) =>
        ts.isIdentifier(current) && (current.text === "err" || current.text === "error"));
      const isNilSuccessCondition = (expression) => {
        if (!ts.isBinaryExpression(expression) || ![ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.EqualsEqualsEqualsToken].includes(expression.operatorToken.kind)) return false;
        const isError = (value) => ts.isIdentifier(value) && (value.text === "err" || value.text === "error");
        const isNil = (value) => value.kind === ts.SyntaxKind.NullKeyword || ts.isIdentifier(value) && value.text === "undefined";
        return isError(expression.left) && isNil(expression.right) || isNil(expression.left) && isError(expression.right);
      };
      const hasFiniteForLoopBound = (loop) => {
        if (!ts.isForStatement(loop) || !loop.initializer || !loop.condition || !loop.incrementor || !ts.isVariableDeclarationList(loop.initializer) || loop.initializer.declarations.length !== 1) return false;
        const declaration = loop.initializer.declarations[0];
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer || !ts.isNumericLiteral(declaration.initializer)) return false;
        if (!ts.isBinaryExpression(loop.condition) || ![ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken].includes(loop.condition.operatorToken.kind)) return false;
        if (!ts.isIdentifier(loop.condition.left) || loop.condition.left.text !== declaration.name.text || !ts.isNumericLiteral(loop.condition.right)) return false;
        return ts.isPostfixUnaryExpression(loop.incrementor) && loop.incrementor.operator === ts.SyntaxKind.PlusPlusToken && ts.isIdentifier(loop.incrementor.operand) && loop.incrementor.operand.text === declaration.name.text;
      };
      const hasFiniteRetryGuard = (loop) => subtreeHas(loop.statement, (current) => {
        if (!ts.isIfStatement(current) || !subtreeHas(current.thenStatement, (node) => ts.isBreakStatement(node) || ts.isReturnStatement(node))) return false;
        let counter = "";
        let literal = false;
        subtreeHas(current.expression, (node) => {
          if (ts.isIdentifier(node) && /(attempt|retry|count)/i.test(node.text)) counter = node.text;
          if (ts.isNumericLiteral(node)) literal = true;
          return counter !== "" && literal;
        });
        const updated = counter && subtreeHas(loop.statement, (node) =>
          ts.isPostfixUnaryExpression(node) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator) && ts.isIdentifier(node.operand) && node.operand.text === counter ||
          ts.isPrefixUnaryExpression(node) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator) && ts.isIdentifier(node.operand) && node.operand.text === counter ||
          ts.isBinaryExpression(node) && [ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.MinusEqualsToken].includes(node.operatorToken.kind) && ts.isIdentifier(node.left) && node.left.text === counter);
        return counter !== "" && literal && updated;
      });
      const retryLoopResolutionForLoop = (loop) => {
        const retryPattern = subtreeHas(loop.statement, (current) => {
          if (ts.isCatchClause(current)) return subtreeHas(current.block, (branch) => ts.isContinueStatement(branch));
          if (!ts.isIfStatement(current) || !isRetryErrorCondition(current.expression)) return false;
          return subtreeHas(current.thenStatement, (branch) => ts.isContinueStatement(branch)) ||
            isNilSuccessCondition(current.expression) && subtreeHas(current.thenStatement, (branch) => ts.isReturnStatement(branch) || ts.isBreakStatement(branch)) ||
            current.elseStatement && subtreeHas(current.elseStatement, (branch) => ts.isContinueStatement(branch));
        });
        if (!retryPattern) return "";
        if (hasFiniteForLoopBound(loop) || hasFiniteRetryGuard(loop)) return "bounded";
        if (ts.isForStatement(loop) && !loop.condition || ts.isWhileStatement(loop) && loop.expression.kind === ts.SyntaxKind.TrueKeyword) return "unbounded";
        return "unknown";
      };
      const retryLoopResolutionForCall = (signature) => {
        if (!signature) return "";
        try {
          if (!checker.getAwaitedType(signature.getReturnType())) return "";
        } catch (_) {
          return "";
        }
        for (let index = activeRetryLoops.length - 1; index >= 0; index--) {
          if (activeRetryLoops[index].resolution) return activeRetryLoops[index].resolution;
        }
        return "";
      };
      const errorHandlingResolutionForCall = (node, signature) => {
        if (!signature) return "";
        let awaited;
        try {
          const returnType = signature.getReturnType();
          awaited = checker.getAwaitedType(returnType);
          if (awaited && checker.typeToString(awaited) === checker.typeToString(returnType)) return "";
        } catch (_) {
          return "unknown";
        }
        if (!awaited) return "";
        const parent = node.parent;
        if (parent && ts.isReturnStatement(parent)) return "propagated";
        if (parent && ts.isPrefixUnaryExpression(parent) && parent.operator === ts.SyntaxKind.VoidKeyword) return "ignored";
        if (parent && ts.isPropertyAccessExpression(parent) && parent.name.text === "catch" && ts.isCallExpression(parent.parent)) {
          const handler = parent.parent.arguments && parent.parent.arguments[0];
          if (!handler) return "unknown";
          if ((ts.isArrowFunction(handler) || ts.isFunctionExpression(handler)) && ts.isBlock(handler.body)) {
            return handler.body.statements.length === 0 ? "ignored" : "handled";
          }
          return "handled";
        }
        if (parent && ts.isAwaitExpression(parent)) {
          let current = parent.parent;
          while (current && !isFunctionNode(current)) {
            if (ts.isTryStatement(current) && node.getStart() >= current.tryBlock.getStart() && node.getEnd() <= current.tryBlock.getEnd() && current.catchClause) {
              return current.catchClause.block.statements.length === 0 ? "ignored" : "handled";
            }
            if (ts.isReturnStatement(current)) return "propagated";
            current = current.parent;
          }
          return "propagated";
        }
        if (parent && ts.isExpressionStatement(parent)) return "ignored";
        return "unknown";
      };
      const errorHandlerFunctionForCall = (node) => {
        const parent = node.parent;
        if (!(parent && ts.isPropertyAccessExpression(parent) && parent.name.text === "catch" && ts.isCallExpression(parent.parent))) return "";
        const handler = parent.parent.arguments && parent.parent.arguments[0];
        if (!handler || !(ts.isArrowFunction(handler) || ts.isFunctionExpression(handler))) return "";
        return functionIDsByNode.get(handler) || "";
      };
      const walk = (node) => {
        if (node !== body && isFunctionNode(node)) return;
        const retryLoopNode = ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node) || ts.isWhileStatement(node) || ts.isDoStatement(node);
        if (retryLoopNode) activeRetryLoops.push({ node, resolution: retryLoopResolutionForLoop(node) });
        if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
          const target = resolveCall(node);
          const position = node.getSourceFile().getLineAndCharacterOfPosition(node.getStart(node.getSourceFile()));
          const callKind = ts.isNewExpression(node) ? "constructor" : (ts.isAwaitExpression(node.parent) ? "await" : (node.questionDotToken ? "optional" : "direct"));
          const dispatch = dispatchMetadata(node);
          let resultStatus = "unknown";
          const signature = ts.isCallExpression(node) ? checker.getResolvedSignature(node) : null;
          if (signature && node.parent && ts.isExpressionStatement(node.parent) && node.parent.expression === node) {
            try {
              if (checker.typeToString(signature.getReturnType()) === "void") resultStatus = "discarded_void";
            } catch (_) {}
          } else if (signature && node.parent && ts.isAwaitExpression(node.parent) && node.parent.expression === node && node.parent.parent && ts.isExpressionStatement(node.parent.parent) && node.parent.parent.expression === node.parent) {
            try {
              const awaitedType = checker.getAwaitedType(signature.getReturnType());
              if (awaitedType && checker.typeToString(awaitedType) === "void") resultStatus = "awaited_discarded_void";
            } catch (_) {}
          }
          const guard = validationGuard(node, signature);
          const call = { caller: fn.id, target: target.target, kind: callKind, ...dispatch, control_flow_block: controlBlockForNode(node), ...guard, result_status: resultStatus, retry_loop_resolution: retryLoopResolutionForCall(signature), error_handling_resolution: errorHandlingResolutionForCall(node, signature), error_handler_function: errorHandlerFunctionForCall(node), resolution: target.resolution, file: fn.file, line: position.line + 1, column: position.character + 1 };
          calls.push(call);
          callTargetsByNode.set(node, target);
          const objectType = objectTypeForConstruction(node);
          if (objectType) {
            const isConstruction = ts.isNewExpression(node);
            const factorySymbol = unwrapSymbol(checker.getSymbolAtLocation(node.expression) || (ts.isPropertyAccessExpression(node.expression) ? checker.getSymbolAtLocation(node.expression.name) : null));
            const creatorClass = fn.node.parent && ts.isClassLike(fn.node.parent) ? fn.node.parent : null;
            const creatorClassSymbol = creatorClass && creatorClass.name ? checker.getSymbolAtLocation(creatorClass.name) : null;
            const creatorModifiers = ts.canHaveModifiers(fn.node) ? ts.getModifiers(fn.node) || [] : [];
            const factoryDeclaration = factorySymbol && (factorySymbol.declarations || []).find((declaration) => ts.isMethodDeclaration(declaration) && ts.isClassLike(declaration.parent));
            const factoryClass = factoryDeclaration ? factoryDeclaration.parent : null;
            const factoryClassSymbol = factoryClass && factoryClass.name ? checker.getSymbolAtLocation(factoryClass.name) : null;
            const factoryModifiers = factoryDeclaration && ts.canHaveModifiers(factoryDeclaration) ? ts.getModifiers(factoryDeclaration) || [] : [];
            objectConstructions.push({
              caller: fn.id,
              type_declaration_id: objectType.id,
              type_name: objectType.name,
              operation: isConstruction ? "domain.object.create" : "domain.object.factory_call",
              kind: isConstruction ? "constructor" : "factory_call",
              creator: fn.name,
              factory_target: isConstruction || !factorySymbol ? "" : factorySymbol.getName(),
              creator_owner_type_declaration_id: creatorClassSymbol ? (declarationIDsBySymbol.get(creatorClassSymbol) || "") : "",
              creator_static: creatorModifiers.some((modifier) => modifier.kind === ts.SyntaxKind.StaticKeyword),
              factory_owner_type_declaration_id: factoryClassSymbol ? (declarationIDsBySymbol.get(factoryClassSymbol) || "") : "",
              factory_static: factoryModifiers.some((modifier) => modifier.kind === ts.SyntaxKind.StaticKeyword),
              resolution: !isConstruction && target.resolution === "unknown" ? "unknown" : "exact",
              file: fn.file,
              line: position.line + 1,
              column: position.character + 1
            });
          }
          {
            const symbol = checker.getSymbolAtLocation(node.expression) || (ts.isPropertyAccessExpression(node.expression) ? checker.getSymbolAtLocation(node.expression.name) : null);
            const operation = semanticKind(node, symbol);
            if (operation) {
              const databaseOperation = /^(database\.(read|write|query)|transaction\.(begin|commit|rollback))$/.test(operation.kind);
              const receiverExpression = ts.isPropertyAccessExpression(node.expression) ? node.expression.expression : null;
              let databaseHandle = "";
              let databaseHandleType = "";
              let databaseHandleResolution = "unknown";
              let databaseHandleTypeResolution = "unknown";
              if (databaseOperation && receiverExpression && ts.isIdentifier(receiverExpression)) {
                const receiverSymbol = unwrapSymbol(checker.getSymbolAtLocation(receiverExpression));
                databaseHandle = receiverSymbol ? (valuesBySymbol.get(receiverSymbol) || declarationIDsBySymbol.get(receiverSymbol) || "") : "";
                if (databaseHandle) databaseHandleResolution = "exact";
                try {
                  const receiverType = checker.getTypeAtLocation(receiverExpression);
                  if (!(receiverType.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown))) {
                    databaseHandleType = checker.typeToString(receiverType);
                    databaseHandleTypeResolution = "exact";
                  }
                } catch (_) {}
              }
              const semanticOperation = {
                ...operation,
                caller: fn.id,
                target: target.target,
                resolution: operation.resolution || "exact",
                control_flow_block: controlBlockForNode(node),
                input_values: (node.arguments || []).flatMap(directValueIDsForExpression),
                database_handle: databaseHandle,
                database_handle_resolution: databaseHandleResolution,
                database_handle_type: databaseHandleType,
                database_handle_type_resolution: databaseHandleTypeResolution,
                database_table: operation.database_table || "",
                database_table_resolution: operation.database_table_resolution || "",
                database_query_inputs: operation.database_query_inputs || [],
                database_query_resolution: operation.database_query_resolution || "",
                lock_mode: operation.lock_mode || "",
                lock_callback: operation.lock_callback || "",
                lock_callback_resolution: operation.lock_callback_resolution || "",
                resource_handle: "",
                resource_handle_resolution: "",
                resource_release_observed: false,
                resource_release_guarantee: "",
                file: fn.file,
                line: position.line + 1,
                column: position.character + 1,
              };
              if (operation.kind === "resource.acquire") {
                let assigned = node.parent;
                while (assigned && (ts.isAwaitExpression(assigned) || ts.isParenthesizedExpression(assigned))) assigned = assigned.parent;
                if (assigned && ts.isVariableDeclaration(assigned) && ts.isIdentifier(assigned.name)) {
                  const assignedSymbol = unwrapSymbol(checker.getSymbolAtLocation(assigned.name));
                  semanticOperation.resource_handle = assignedSymbol ? valuesBySymbol.get(assignedSymbol) || "" : "";
                  semanticOperation.resource_handle_resolution = semanticOperation.resource_handle ? "exact" : "unknown";
                } else {
                  semanticOperation.resource_handle_resolution = "unknown";
                }
              } else if (operation.kind === "resource.release" && ts.isPropertyAccessExpression(node.expression)) {
                semanticOperation.resource_handle = valueIDForExpression(node.expression.expression);
                semanticOperation.resource_handle_resolution = semanticOperation.resource_handle ? "exact" : "unknown";
              }
              semanticOperations.push(semanticOperation);
              semanticOperationNodes.set(semanticOperation, node);
              if (operation.kind === "database.query") addDiagnostic("semantic_database_query_effect_unknown", "semantic_operations", fn.file, position.line + 1);
              if (operation.kind === "network.request" && (operation.destination_resolution !== "exact" || operation.request_resolution !== "exact")) addDiagnostic("semantic_network_target_unknown", "semantic_operations", fn.file, position.line + 1);
              if (operation.kind === "reliability.timeout" && operation.duration_resolution !== "exact") addDiagnostic("semantic_timeout_value_unknown", "semantic_operations", fn.file, position.line + 1);
              if (operation.kind === "security.tls_certificate_verification" && operation.setting_resolution !== "exact") addDiagnostic("security_tls_configuration_unknown", "security_configuration", fn.file, position.line + 1);
            } else if (target.resolution === "external" && ts.isCallExpression(node)) {
              addDiagnostic("semantic_external_call_unclassified", "semantic_operations", fn.file, position.line + 1);
            }
          }
          if (target.resolution === "unknown") {
            callPartial = true;
            addDiagnostic("call_graph_dynamic_target_unresolved", "call_graph", fn.file, position.line + 1);
          }
          if (target.resolution === "exact") {
            const parameters = parametersByFunction.get(target.target) || [];
            const argumentsList = node.arguments || [];
            for (let index = 0; index < argumentsList.length; index++) {
              const sourceID = valueIDForExpression(argumentsList[index]);
              const targetID = parameters[index];
              if (sourceID && targetID) addDataFlow(sourceID, targetID, "call.argument");
              else if (targetID) dataFlowPartial = true;
            }
          }
        }
        if (ts.isVariableDeclaration(node) && node.name && ts.isIdentifier(node.name)) {
          const symbol = checker.getSymbolAtLocation(node.name);
          const targetID = symbol ? valuesBySymbol.get(symbol) : "";
          if (targetID) {
            const value = dataFlowValues.get(targetID);
            value.function = fn.id;
            dataFlowValues.set(targetID, value);
            connectExpression(node.initializer, targetID, "assignment");
          } else if (node.initializer && !ts.isArrowFunction(node.initializer) && !ts.isFunctionExpression(node.initializer)) {
            dataFlowPartial = true;
          }
        }
        const appendMonetaryArithmetic = (expression, operator, left, right) => {
          const arithmeticType = (operand) => {
            if (!operand) return "not_applicable";
            try {
              const type = checker.getTypeAtLocation(operand);
              const normalized = checker.getBaseTypeOfLiteralType(type);
              if (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return "unknown";
              if (normalized.flags & ts.TypeFlags.NumberLike) return "number";
              if (normalized.flags & ts.TypeFlags.BigIntLike) return "bigint";
              return "non_numeric";
            } catch (_) {
              return "unknown";
            }
          };
          const leftType = arithmeticType(left);
          const rightType = arithmeticType(right);
          const resultType = arithmeticType(expression);
          const position = expression.getSourceFile().getLineAndCharacterOfPosition(expression.getStart(expression.getSourceFile()));
          const unresolved = [leftType, rightType, resultType].includes("unknown");
          semanticOperations.push({
            kind: "domain.monetary_arithmetic", caller: fn.id, target: "",
            module: "", symbol: "", resolution: "exact",
            operator, left_type: leftType, right_type: rightType,
            result_type: resultType, type_resolution: unresolved ? "unknown" : "exact",
            control_flow_block: controlBlockForNode(expression), input_values: [],
            file: fn.file, line: position.line + 1, column: position.character + 1,
          });
        };
        if (ts.isBinaryExpression(node) && [
          ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken,
          ts.SyntaxKind.SlashToken, ts.SyntaxKind.PercentToken, ts.SyntaxKind.AsteriskAsteriskToken,
          ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.MinusEqualsToken,
          ts.SyntaxKind.AsteriskEqualsToken, ts.SyntaxKind.SlashEqualsToken,
          ts.SyntaxKind.PercentEqualsToken, ts.SyntaxKind.AsteriskAsteriskEqualsToken,
        ].includes(node.operatorToken.kind)) {
          appendMonetaryArithmetic(node, node.operatorToken.getText(), node.left, node.right);
        }
        if (ts.isPrefixUnaryExpression(node) && [
          ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken,
          ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken,
        ].includes(node.operator)) {
          appendMonetaryArithmetic(node, ts.tokenToString(node.operator), node.operand, null);
        }
        if (ts.isPostfixUnaryExpression(node) && [
          ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken,
        ].includes(node.operator)) {
          appendMonetaryArithmetic(node, ts.tokenToString(node.operator), node.operand, null);
        }
        if (ts.isBinaryExpression(node) && [
          ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.MinusEqualsToken,
          ts.SyntaxKind.AsteriskEqualsToken, ts.SyntaxKind.SlashEqualsToken,
          ts.SyntaxKind.PercentEqualsToken, ts.SyntaxKind.AsteriskAsteriskEqualsToken,
        ].includes(node.operatorToken.kind)) {
          appendDomainStateWrite(node, node.left);
        }
        if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
            [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator)) {
          appendDomainStateWrite(node, node.operand);
        }
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
          const sourceID = valueIDForExpression(node.right);
          const targetSymbol = ts.isIdentifier(node.left) ? unwrapSymbol(checker.getSymbolAtLocation(node.left)) : null;
          const targetID = targetSymbol ? valuesBySymbol.get(targetSymbol) : "";
          if (sourceID && targetID) addDataFlow(sourceID, targetID, "assignment");
          else if (node.right) dataFlowPartial = true;
        }
        if (ts.isReturnStatement(node) && node.expression) connectExpression(node.expression, returnID, "return");
        ts.forEachChild(node, walk);
        if (retryLoopNode) activeRetryLoops.pop();
      };
      if (ts.isBlock(body)) walk(body);
      else {
        connectExpression(body, returnID, "return");
        walk(body);
      }
    }

    for (const source of program.getSourceFiles()) {
      if (!insideRoot(source.fileName) || !sourceExtension.test(source.fileName) || declarationFile.test(source.fileName)) continue;
      if (ownerConfig(source.fileName, configRel) !== configRel) continue;
      const inspectModuleScope = (node) => {
        if (isFunctionNode(node)) return;
        if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
          const position = source.getLineAndCharacterOfPosition(node.getStart(source));
          callPartial = true;
          controlFlowPartial = true;
          addDiagnostic("call_graph_module_initializer_unmodeled", "call_graph", relative(source.fileName), position.line + 1);
          addDiagnostic("control_flow_module_initializer_unmodeled", "control_flow", relative(source.fileName), position.line + 1);
        }
        if (ts.isImportDeclaration(node) && !node.importClause) {
          const position = source.getLineAndCharacterOfPosition(node.getStart(source));
          controlFlowPartial = true;
          addDiagnostic("control_flow_side_effect_import_unmodeled", "control_flow", relative(source.fileName), position.line + 1);
        }
        ts.forEachChild(node, inspectModuleScope);
      };
      inspectModuleScope(source);
    }

    const syntaxDiagnostics = new Set(program.getSyntacticDiagnostics().map((diagnostic) => `${diagnostic.code}:${diagnostic.file ? diagnostic.file.fileName : ""}:${diagnostic.start || 0}`));
    for (const diagnostic of ts.getPreEmitDiagnostics(program)) {
      if (diagnostic.category !== ts.DiagnosticCategory.Error) continue;
      const isSyntax = syntaxDiagnostics.has(`${diagnostic.code}:${diagnostic.file ? diagnostic.file.fileName : ""}:${diagnostic.start || 0}`);
      if (isSyntax) parseErrors++;
      else typeErrors++;
      const file = diagnostic.file && insideRoot(diagnostic.file.fileName) ? relative(diagnostic.file.fileName) : configRel;
      addDiagnostic(`${isSyntax ? "syntax" : "type"}_${diagnostic.code}`, isSyntax ? "syntax" : "types", file, diagnostic.file ? diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start || 0).line + 1 : 0);
    }
  }

  const maxDominanceBlocks = 128;
  for (const fn of controlFlowFunctions) {
    const blocks = controlFlowBlocks.filter((block) => block.function === fn.id);
    const blockIDs = blocks.map((block) => block.id);
    if (blocks.length > maxDominanceBlocks) {
      controlFlowPartial = true;
      const declaration = functionNodes.find((item) => item.id === fn.id);
      addDiagnostic("control_flow_dominance_limit_exceeded", "control_flow", fn.id.split(":")[0], declaration ? declaration.line : 0);
      continue;
    }
    const blockSet = new Set(blockIDs);
    const predecessors = new Map(blockIDs.map((id) => [id, []]));
    for (const edge of controlFlowEdges) {
      if (edge.kind !== "dominates" && blockSet.has(edge.to) && blockSet.has(edge.from)) predecessors.get(edge.to).push(edge.from);
    }
    const dominators = new Map();
    for (const id of blockIDs) dominators.set(id, id === fn.entry_block ? new Set([id]) : new Set(blockIDs));
    let changed = true;
    let rounds = 0;
    while (changed && rounds++ <= maxDominanceBlocks) {
      changed = false;
      for (const id of blockIDs) {
        if (id === fn.entry_block) continue;
        const preds = predecessors.get(id) || [];
        let next;
        if (preds.length === 0) next = new Set();
        else {
          next = new Set(dominators.get(preds[0]) || []);
          for (const pred of preds.slice(1)) {
            const predDominators = dominators.get(pred) || new Set();
            for (const candidate of [...next]) if (!predDominators.has(candidate)) next.delete(candidate);
          }
        }
        next.add(id);
        const previous = dominators.get(id) || new Set();
        if (next.size !== previous.size || [...next].some((candidate) => !previous.has(candidate))) {
          dominators.set(id, next);
          changed = true;
        }
      }
    }
    if (changed) {
      controlFlowPartial = true;
      const declaration = functionNodes.find((item) => item.id === fn.id);
      addDiagnostic("control_flow_dominance_convergence_limit", "control_flow", fn.id.split(":")[0], declaration ? declaration.line : 0);
      continue;
    }
    for (const id of blockIDs) {
      for (const dominator of dominators.get(id) || []) {
        if (dominator !== id) controlFlowEdges.push({ from: dominator, to: id, kind: "dominates", condition: "" });
      }
    }
  }

  const allPathsReachOutcome = (start, outcomes, functionID) => {
    const state = new Map();
    const visit = (block) => {
      if (outcomes.has(block)) return true;
      if (state.get(block) === 1 || state.get(block) === 3) return false;
      if (state.get(block) === 2) return true;
      state.set(block, 1);
      const next = controlFlowEdges.filter((edge) => edge.from === block && edge.kind !== "dominates" && controlFlowBlocks.some((candidate) => candidate.id === edge.to && candidate.function === functionID)).map((edge) => edge.to);
      if (next.length === 0 || next.some((successor) => !visit(successor))) {
        state.set(block, 3);
        return false;
      }
      state.set(block, 2);
      return true;
    };
    const first = controlFlowEdges.filter((edge) => edge.from === start && edge.kind !== "dominates").map((edge) => edge.to);
    return first.length > 0 && first.every(visit);
  };
  for (const acquire of semanticOperations.filter((operation) => operation.kind === "resource.acquire")) {
    const releases = semanticOperations.filter((operation) => operation.kind === "resource.release" &&
      operation.caller === acquire.caller && operation.resource_handle_resolution === "exact" &&
      operation.resource_handle === acquire.resource_handle);
    acquire.resource_release_observed = releases.length > 0;
    if (acquire.resource_handle_resolution !== "exact" || releases.length === 0 || controlFlowPartial) {
      acquire.resource_release_guarantee = "unknown";
      continue;
    }
    const releaseBlocks = new Set(releases.map((release) => release.control_flow_block).filter(Boolean));
    acquire.resource_release_guarantee = allPathsReachOutcome(acquire.control_flow_block, releaseBlocks, acquire.caller)
      ? "all_exit_paths" : "incomplete";
  }
  const containsNode = (root, target) => {
    if (!root || !target) return false;
    if (root === target) return true;
    let found = false;
    ts.forEachChild(root, (child) => {
      if (!found && containsNode(child, target)) found = true;
    });
    return found;
  };
  for (const fn of controlFlowFunctions) {
    const beginOperations = semanticOperations.filter((operation) => operation.caller === fn.id && operation.kind === "transaction.begin" && operation.database_handle_resolution === "exact");
    const outcomes = semanticOperations.filter((operation) => operation.caller === fn.id && (operation.kind === "transaction.commit" || operation.kind === "transaction.rollback") && operation.database_handle_resolution === "exact");
    for (const begin of beginOperations) {
      const matchingBegins = beginOperations.filter((candidate) => candidate.database_handle === begin.database_handle);
      const matchingOutcomes = outcomes.filter((outcome) => outcome.database_handle === begin.database_handle);
      const outcomeBlocks = new Set(matchingOutcomes.map((outcome) => outcome.control_flow_block).filter(Boolean));
      const localCallUnmodeled = calls.some((call) => call.caller === fn.id && functionNodesByID.has(call.target));
      begin.outcome_attempt_resolution = begin.database_handle_resolution === "exact" && matchingBegins.length === 1 && !controlFlowPartial && !localCallUnmodeled ? "exact" : "unknown";
      if (begin.outcome_attempt_resolution === "exact" && allPathsReachOutcome(begin.control_flow_block, outcomeBlocks, fn.id)) {
        begin.outcome_attempt_guarantee = "all_success_paths";
      }
    }
  }
  for (const operation of semanticOperations) {
    if (operation.kind !== "database.write") continue;
    const begins = semanticOperations.filter((candidate) => candidate.kind === "transaction.begin" && candidate.caller === operation.caller && candidate.database_handle_resolution === "exact" && candidate.database_handle === operation.database_handle);
    if (begins.length !== 1 || operation.database_handle_resolution !== "exact") continue;
    const node = semanticOperationNodes.get(operation);
    const functionNode = functionNodesByID.get(operation.caller);
    let enclosingTry = null;
    for (let current = node && node.parent; current && current !== (functionNode && functionNode.node); current = current.parent) {
      if (ts.isTryStatement(current) && containsNode(current.tryBlock, node)) {
        enclosingTry = current;
        break;
      }
    }
    if (!enclosingTry || !enclosingTry.catchClause) {
      operation.rollback_on_error_resolution = "unknown";
      continue;
    }
    const firstCatchStatement = enclosingTry.catchClause.block.statements[0];
    const rollback = semanticOperations.find((candidate) => candidate.kind === "transaction.rollback" && candidate.caller === operation.caller && candidate.database_handle_resolution === "exact" && candidate.database_handle === operation.database_handle && containsNode(enclosingTry.catchClause.block, semanticOperationNodes.get(candidate)));
    operation.rollback_on_error_resolution = "exact";
    if (rollback && firstCatchStatement && ts.isExpressionStatement(firstCatchStatement) && ts.isAwaitExpression(firstCatchStatement.expression) && containsNode(firstCatchStatement, semanticOperationNodes.get(rollback))) {
      operation.rollback_on_error_guarantee = "all_error_paths";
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
  credentialLiterals.sort((a, b) => `${a.file}:${a.line}:${a.column}:${a.name}`.localeCompare(`${b.file}:${b.line}:${b.column}:${b.name}`));
  calls.sort((a, b) => `${a.file}:${a.line}:${a.column}:${a.caller}:${a.target}`.localeCompare(`${b.file}:${b.line}:${b.column}:${b.caller}:${b.target}`));
  semanticOperations.sort((a, b) => `${a.file}:${a.line}:${a.column}:${a.kind}`.localeCompare(`${b.file}:${b.line}:${b.column}:${b.kind}`));
  controlFlowFunctions.sort((a, b) => a.id.localeCompare(b.id));
  controlFlowBlocks.sort((a, b) => a.id.localeCompare(b.id));
  controlFlowEdges.sort((a, b) => `${a.from}:${a.to}:${a.kind}:${a.condition}`.localeCompare(`${b.from}:${b.to}:${b.kind}:${b.condition}`));
  const uniqueDataEdges = new Map(dataFlowEdges.map((edge) => [`${edge.from}:${edge.to}:${edge.kind}`, edge]));
  const valueList = [...dataFlowValues.values()].sort((a, b) => a.id.localeCompare(b.id));
  const flowEdgeList = [...uniqueDataEdges.values()].sort((a, b) => `${a.from}:${a.to}:${a.kind}`.localeCompare(`${b.from}:${b.to}:${b.kind}`));
  diagnostics.sort((a, b) => `${a.path}:${a.line}:${a.feature}:${a.code}`.localeCompare(`${b.path}:${b.line}:${b.feature}:${b.code}`));
  process.stdout.write(JSON.stringify({
    files: fileList,
    declarations,
    dependencies,
    calls,
    control_flow_functions: controlFlowFunctions,
    control_flow_blocks: controlFlowBlocks,
    control_flow_edges: controlFlowEdges,
    data_flow_values: valueList,
    data_flow_edges: flowEdgeList,
    semantic_operations: semanticOperations,
    object_constructions: objectConstructions,
    credential_literals: credentialLiterals,
    diagnostics,
    syntax_coverage: parseErrors === 0 ? "complete" : "partial",
    types_coverage: typeErrors === 0 ? "complete" : "partial",
    dependencies_coverage: unresolved === 0 ? "complete" : "partial",
    call_coverage: callPartial ? "partial" : "complete",
    control_flow_coverage: controlFlowPartial ? "partial" : "complete",
    data_flow_coverage: dataFlowPartial ? "partial" : "complete"
  }));
}

try {
  main();
} catch (error) {
  process.stderr.write(String(error && error.message ? error.message : "TypeScript analysis failed"));
  process.exitCode = 1;
}
