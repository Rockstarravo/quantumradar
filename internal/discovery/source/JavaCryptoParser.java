import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.tools.*;

class JavaCryptoParser {
    // purpose is the wire purpose a call on this API shows; "-" for none.
    record Api(String library, String purpose, Map<String, String> algorithms) {}
    record Finding(String kind, String value, String purpose, long line) {}

    static final Map<String, Api> APIS = Map.of(
        "javax.crypto.Cipher", new Api("JCE", "encryption", Map.of(
            "AES", "AES", "AES/GCM/NOPADDING", "AES", "AES/CBC/PKCS5PADDING", "AES",
            "RSA", "RSA", "RSA/ECB/OAEPWITHSHA-256ANDMGF1PADDING", "RSA",
            "DESEDE", "3DES", "CHACHA20-POLY1305", "ChaCha20-Poly1305")),
        "java.security.MessageDigest", new Api("JCA", "digest", Map.of(
            "MD5", "MD5", "SHA-1", "SHA-1", "SHA-256", "SHA-256",
            "SHA-384", "SHA-384", "SHA-512", "SHA-512")),
        "java.security.Signature", new Api("JCA", "signature", Map.of(
            "SHA256WITHRSA", "RSA", "RSASSA-PSS", "RSA",
            "SHA256WITHECDSA", "ECDSA", "ED25519", "Ed25519")),
        "java.security.KeyPairGenerator", new Api("JCA", "-", Map.of(
            "RSA", "RSA", "EC", "EC", "ED25519", "Ed25519")));

    public static void main(String[] args) throws Exception {
        byte[] input = System.in.readNBytes((1 << 20) + 1);
        if (input.length > (1 << 20)) System.exit(1);
        String source = new String(input, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) System.exit(1);
        SimpleJavaFileObject unit = new SimpleJavaFileObject(
            URI.create("memory:///Fixture.java"), JavaFileObject.Kind.SOURCE) {
            @Override public CharSequence getCharContent(boolean ignored) { return source; }
        };
        boolean[] invalid = {false};
        try (StandardJavaFileManager files = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, files,
                event -> { if (event.getKind() == Diagnostic.Kind.ERROR) invalid[0] = true; },
                List.of("-proc:none"), null, List.of(unit));
            var tree = task.parse().iterator().next();
            if (invalid[0]) System.exit(1);
            List<Finding> facts = inspect(tree, Trees.instance(task).getSourcePositions());
            for (Finding fact : facts) {
                System.out.println(fact.kind() + "\t" + fact.value() + "\t" + fact.purpose() + "\t" + fact.line());
            }
        }
    }

    private static List<Finding> inspect(CompilationUnitTree tree, SourcePositions positions) {
        List<Finding> facts = new ArrayList<>();
        Map<String, Api> imports = new HashMap<>();
        Set<String> shadowed = new HashSet<>();
        for (ImportTree item : tree.getImports()) {
            if (item.isStatic()) continue;
            String name = item.getQualifiedIdentifier().toString();
            String alias = name.substring(name.lastIndexOf('.') + 1);
            Api api = APIS.get(name);
            if (api != null) {
                if (imports.put(alias, api) != null) shadowed.add(alias);
                add(facts, "import", api.library(), "-", tree, positions, item);
            } else {
                shadowed.add(alias);
            }
        }
        new TreeScanner<Void, Void>() {
            @Override public Void visitVariable(VariableTree node, Void unused) {
                shadowed.add(node.getName().toString());
                return super.visitVariable(node, unused);
            }
            @Override public Void visitClass(ClassTree node, Void unused) {
                shadowed.add(node.getSimpleName().toString());
                return super.visitClass(node, unused);
            }
            @Override public Void visitTypeParameter(TypeParameterTree node, Void unused) {
                shadowed.add(node.getName().toString());
                return super.visitTypeParameter(node, unused);
            }
        }.scan(tree, null);
        new TreeScanner<Void, Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree call, Void unused) {
                if (call.getMethodSelect() instanceof MemberSelectTree method
                    && method.getIdentifier().contentEquals("getInstance")
                    && !call.getArguments().isEmpty()
                    && call.getArguments().getFirst() instanceof LiteralTree literal
                    && literal.getValue() instanceof String algorithm) {
                    String owner = method.getExpression().toString();
                    int dot = owner.indexOf('.');
                    String head = dot < 0 ? owner : owner.substring(0, dot);
                    if (!shadowed.contains(head)) {
                        Api api = dot < 0 ? imports.get(owner) : APIS.get(owner);
                        String canonical = api == null ? null : api.algorithms().get(algorithm.toUpperCase(Locale.ROOT));
                        if (canonical != null) add(facts, "static_call", canonical, api.purpose(), tree, positions, call);
                    }
                }
                return super.visitMethodInvocation(call, unused);
            }
        }.scan(tree, null);
        return facts;
    }

    private static void add(List<Finding> facts, String kind, String value, String purpose,
                            CompilationUnitTree tree, SourcePositions positions, Tree node) {
        if (facts.size() >= 20_000) throw new IllegalArgumentException("finding limit");
        long offset = positions.getStartPosition(tree, node);
        if (offset >= 0) facts.add(new Finding(kind, value, purpose, tree.getLineMap().getLineNumber(offset)));
    }
}
