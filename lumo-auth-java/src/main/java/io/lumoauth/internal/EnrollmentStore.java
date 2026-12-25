package io.lumoauth.internal;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.StoredEnrollment;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The files of an agent enrollment on this machine ({@code sdk-contract/vectors/agent-enrollment.json}).
 * An enrollment is two files in {@code <home>/agents/<deployment>/<organization>/}:
 * {@code <profile>.json} with public values, and {@code <profile>.key.pem} with the private key as
 * unencrypted PKCS#8 PEM. On a POSIX system each directory is created with mode 0700 and each file
 * with mode 0600. A file gets its final mode when it is created: the store creates a temporary file
 * in the same directory and renames it.
 *
 * <p>No message of this class contains key material. A message about the key names the file only.
 */
public final class EnrollmentStore {

    public static final String DEFAULT_PROFILE = "default";
    /** The directory name of the organization when the deployment is a custom domain. */
    public static final String NO_ORGANIZATION = "_";

    private static final Pattern PROFILE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
    private static final Pattern DIRECTORY_NAME = Pattern.compile("^[A-Za-z0-9_\\[][A-Za-z0-9._\\-\\[\\]]{0,254}$");
    private static final Set<PosixFilePermission> DIRECTORY_MODE = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_MODE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OPEN_TO_OTHERS = EnumSet.of(
        PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
        PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);

    /** The writer of the JSON file. It writes a member without a value as null, as the file format says. */
    private static final com.fasterxml.jackson.databind.ObjectWriter FILE_WRITER =
        new com.fasterxml.jackson.databind.ObjectMapper().writerWithDefaultPrettyPrinter();

    private EnrollmentStore() {
    }

    /**
     * The two files of one enrollment.
     *
     * @param directory {@code <home>/agents/<deployment>/<organization>}
     * @param json      {@code <profile>.json}
     * @param key       {@code <profile>.key.pem}
     * @param profile   the profile name
     */
    public record Location(Path directory, Path json, Path key, String profile) {

        /** Whether both files exist: a stored enrollment is complete only then. */
        public boolean complete() {
            return Files.isRegularFile(json) && Files.isRegularFile(key);
        }
    }

    /**
     * A stored enrollment and its key.
     *
     * @param values   the JSON file
     * @param key      the private key of the key file
     * @param location where the two files are
     */
    public record Loaded(StoredEnrollment values, SigningKey key, Location location) {

        @Override
        public String toString() {
            return "Loaded[" + location.json() + "]";
        }
    }

    /** The directory of LumoAuth's files: the option, else {@code LUMOAUTH_HOME}, else {@code .lumoauth} in the user's home directory. */
    public static Path home(Path option) {
        if (option != null) {
            return option;
        }
        String fromEnvironment = Env.get(Env.HOME);
        if (fromEnvironment != null && !fromEnvironment.isBlank()) {
            return Path.of(fromEnvironment);
        }
        String userHome = System.getProperty("user.home");
        if (userHome == null || userHome.isBlank()) {
            throw new LumoAuthConfigException("the user's home directory is not known: set LUMOAUTH_HOME to the directory "
                + "that holds LumoAuth's files on this machine");
        }
        return Path.of(userHome, ".lumoauth");
    }

    /** The profile name: the option, else {@code LUMOAUTH_AGENT_PROFILE}, else {@code default}. An option that is given must be valid. */
    public static String profile(String option) {
        String name = option;
        if (name == null) {
            String fromEnvironment = Env.get(Env.AGENT_PROFILE);
            name = fromEnvironment == null ? DEFAULT_PROFILE : fromEnvironment;
        }
        if (!PROFILE.matcher(name).matches()) {
            throw new LumoAuthConfigException("the agent profile name is not valid: use 1 to 64 characters of letters, "
                + "digits, '.', '_' and '-', and start with a letter or a digit");
        }
        return name;
    }

    /** The directory name of a deployment: the host of its URL in lower case, with {@code _<port>} when the URL names a port. */
    public static String deployment(String urlOrHost) {
        String value = urlOrHost == null ? "" : urlOrHost.strip();
        if (!value.contains("://")) {
            value = "https://" + value;
        }
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException e) {
            throw new LumoAuthConfigException("the LumoAuth URL is not a valid URL");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new LumoAuthConfigException("the LumoAuth URL has no host");
        }
        String name = host.toLowerCase(Locale.ROOT).replace(':', '_');
        if (uri.getPort() != -1) {
            name = name + "_" + uri.getPort();
        }
        return directoryName(name, "the host of the LumoAuth URL");
    }

    /** Where the enrollment of a deployment, an organization and a profile is stored. */
    public static Location locate(Path home, String baseUrl, String orgId, String customDomain, String profile) {
        String deployment;
        String organization;
        if (customDomain != null && !customDomain.isBlank()) {
            deployment = deployment(customDomain);
            organization = NO_ORGANIZATION;
        } else {
            if (orgId == null || orgId.isBlank()) {
                throw new LumoAuthConfigException("an organization is required to find an agent enrollment: "
                    + "set LUMOAUTH_ORG_ID or pass orgId");
            }
            deployment = deployment(baseUrl);
            organization = directoryName(orgId, "the organization id");
        }
        Path directory = home.resolve("agents").resolve(deployment).resolve(organization);
        return new Location(directory, directory.resolve(profile + ".json"), directory.resolve(profile + ".key.pem"), profile);
    }

    /**
     * Every stored enrollment of a profile under {@code <home>/agents/<deployment>/<organization>/}.
     *
     * @param deployment a deployment directory name to look in, or null for every deployment
     */
    public static List<Location> find(Path home, String profile, String deployment) {
        List<Location> found = new ArrayList<>();
        Path agents = home.resolve("agents");
        if (!Files.isDirectory(agents)) {
            return found;
        }
        try (DirectoryStream<Path> deployments = Files.newDirectoryStream(agents)) {
            for (Path deploymentDirectory : deployments) {
                if (!Files.isDirectory(deploymentDirectory)
                    || deployment != null && !deploymentDirectory.getFileName().toString().equals(deployment)) {
                    continue;
                }
                try (DirectoryStream<Path> organizations = Files.newDirectoryStream(deploymentDirectory)) {
                    for (Path directory : organizations) {
                        Path json = directory.resolve(profile + ".json");
                        if (Files.isRegularFile(json)) {
                            found.add(new Location(directory, json, directory.resolve(profile + ".key.pem"), profile));
                        }
                    }
                }
            }
        } catch (IOException e) {
            throw new LumoAuthConfigException("the stored agent enrollments under " + agents + " could not be listed: "
                + e.getClass().getSimpleName());
        }
        found.sort((a, b) -> a.json().compareTo(b.json()));
        return found;
    }

    /**
     * Writes the two files of an enrollment: the key file first, then the JSON file.
     *
     * @param replace whether files that exist are replaced; without it a file that exists is an error
     */
    public static void write(Location location, String privateKeyPem, Map<String, Object> json, boolean replace) {
        if (!replace && (Files.exists(location.json()) || Files.exists(location.key()))) {
            throw new LumoAuthConfigException("an agent enrollment is already stored at " + location.json()
                + ": pass replace(true) to replace it, or delete " + location.json().getFileName() + " and "
                + location.key().getFileName());
        }
        try {
            createDirectories(location.directory());
            writeFile(location.key(), privateKeyPem.getBytes(StandardCharsets.US_ASCII));
            writeFile(location.json(), (FILE_WRITER.writeValueAsString(json) + "\n")
                .getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new LumoAuthConfigException("the agent enrollment could not be stored in " + location.directory() + ": "
                + e.getClass().getSimpleName());
        }
    }

    /**
     * Reads a stored enrollment. Returns null when neither file exists.
     *
     * @throws LumoAuthConfigException one file is missing, the JSON cannot be read, the version is
     *                                 not 1, the key file is open to other users, or the key does
     *                                 not match {@code key_id}
     */
    public static Loaded load(Location location) {
        boolean hasJson = Files.isRegularFile(location.json());
        boolean hasKey = Files.isRegularFile(location.key());
        if (!hasJson && !hasKey) {
            return null;
        }
        if (!hasJson) {
            throw new LumoAuthConfigException("the agent enrollment at " + location.directory() + " is not complete: "
                + location.json().getFileName() + " is missing. Run LumoAgent.enroll with replace(true) to enroll again");
        }
        StoredEnrollment values = readJson(location.json());
        String keyFile = values.keyFile() == null || values.keyFile().isBlank()
            ? location.profile() + ".key.pem" : values.keyFile();
        if (keyFile.contains("/") || keyFile.contains("\\") || keyFile.equals("..") || keyFile.equals(".")) {
            throw new LumoAuthConfigException("the agent enrollment " + location.json()
                + " is not valid: key_file must be a file name in the same directory, not a path");
        }
        Path key = location.directory().resolve(keyFile);
        if (!Files.isRegularFile(key)) {
            throw new LumoAuthConfigException("the agent enrollment " + location.json() + " is not complete: the key file "
                + key + " is missing. Run LumoAgent.enroll with replace(true) to enroll again");
        }
        requirePrivate(key);
        SigningKey signingKey;
        try {
            String pem = Files.readString(key, StandardCharsets.US_ASCII);
            signingKey = SigningKey.fromPem(pem, blankToNull(values.keyAlg()), null);
        } catch (IOException | RuntimeException e) {
            // The cause is left out: a parser's message could quote a part of the file.
            throw new LumoAuthConfigException("the key file " + key + " could not be read as a PKCS#8 PEM private key");
        }
        String thumbprint = signingKey.thumbprint();
        if (values.keyId() == null || !values.keyId().equals(thumbprint)) {
            throw new LumoAuthConfigException("the key file " + key + " does not hold the key of the agent enrollment "
                + location.json() + ": key_id is not the thumbprint of the key. Run LumoAgent.enroll with replace(true) "
                + "to enroll again");
        }
        Location actual = new Location(location.directory(), location.json(), key, location.profile());
        return new Loaded(values, signingKey.withKeyId(values.keyId()), actual);
    }

    /** The fingerprint that a person compares: the first 16 characters of a thumbprint in four groups of four. */
    public static String fingerprint(String thumbprint) {
        String head = thumbprint.length() > 16 ? thumbprint.substring(0, 16) : thumbprint;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < head.length(); i += 4) {
            if (i > 0) {
                out.append('-');
            }
            out.append(head, i, Math.min(i + 4, head.length()));
        }
        return out.toString();
    }

    private static StoredEnrollment readJson(Path json) {
        JsonNode node;
        try {
            node = Json.tryParse(Files.readAllBytes(json));
        } catch (IOException e) {
            node = null;
        }
        if (node == null || !node.isObject()) {
            throw new LumoAuthConfigException("the agent enrollment " + json + " could not be read as a JSON object. "
                + "Run LumoAgent.enroll with replace(true) to enroll again");
        }
        JsonNode version = node.get("version");
        if (version == null || !version.isInt() || version.intValue() != StoredEnrollment.VERSION) {
            throw new LumoAuthConfigException("the agent enrollment " + json + " has a version that this SDK does not read: "
                + "expected version " + StoredEnrollment.VERSION + ". Update the SDK, or enroll again with replace(true)");
        }
        StoredEnrollment values;
        try {
            values = Json.convert(node, StoredEnrollment.class, "stored agent enrollment");
        } catch (RuntimeException e) {
            throw new LumoAuthConfigException("the agent enrollment " + json + " has a member of an unexpected type. "
                + "Run LumoAgent.enroll with replace(true) to enroll again");
        }
        if (isBlank(values.agentId()) || isBlank(values.issuer())) {
            throw new LumoAuthConfigException("the agent enrollment " + json + " is not complete: agent_id and issuer are "
                + "required. Run LumoAgent.enroll with replace(true) to enroll again");
        }
        return values;
    }

    /** Refuses a key file that the group or others can use, or that another user owns (POSIX only). */
    private static void requirePrivate(Path key) {
        if (!isPosix(key)) {
            return;
        }
        try {
            Set<PosixFilePermission> mode = Files.getPosixFilePermissions(key);
            for (PosixFilePermission permission : mode) {
                if (OPEN_TO_OTHERS.contains(permission)) {
                    throw new LumoAuthConfigException("the key file " + key + " is open to other users (mode "
                        + PosixFilePermissions.toString(mode) + "): run `chmod 600 " + key + "`, and enroll again when "
                        + "another person could have read the file");
                }
            }
            if (ownedByAnotherUser(key)) {
                throw new LumoAuthConfigException("the key file " + key + " belongs to another user: the agent reads only "
                    + "a key file that its own user owns, with `chmod 600`");
            }
        } catch (IOException | UnsupportedOperationException e) {
            throw new LumoAuthConfigException("the mode of the key file " + key + " could not be read: "
                + e.getClass().getSimpleName());
        }
    }

    /**
     * Whether another user owns the file. Where the platform does not tell the user of this process
     * without extra libraries, the answer is false: the mode check above still applies, and a file of
     * mode 0600 that another user owns cannot be read by an ordinary user.
     */
    private static boolean ownedByAnotherUser(Path key) throws IOException {
        Path self = Path.of("/proc/self");
        try {
            if (Files.isDirectory(self)) {
                return !Files.getAttribute(self, "unix:uid").equals(Files.getAttribute(key, "unix:uid"));
            }
        } catch (IOException | RuntimeException e) {
            // No usable /proc: the name of the user is asked below.
        }
        String name = System.getProperty("user.name");
        if (name == null || name.isBlank()) {
            return false;
        }
        UserPrincipal current;
        try {
            current = key.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(name);
        } catch (IOException | RuntimeException e) {
            return false;
        }
        return !Files.getOwner(key).equals(current);
    }

    private static void createDirectories(Path directory) throws IOException {
        if (isPosix(directory)) {
            Files.createDirectories(directory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        } else {
            Files.createDirectories(directory);
        }
    }

    /** Creates the file with its final mode under a temporary name in the same directory, then renames it. */
    private static void writeFile(Path target, byte[] content) throws IOException {
        Path temporary = createPrivateFile(target.getParent(), "." + target.getFileName() + ".", ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static Path createPrivateFile(Path directory, String prefix, String suffix) throws IOException {
        if (isPosix(directory)) {
            return Files.createTempFile(directory, prefix, suffix, PosixFilePermissions.asFileAttribute(FILE_MODE));
        }
        FileAttribute<List<AclEntry>> ownerOnly = ownerOnlyAcl(directory);
        if (ownerOnly != null) {
            try {
                return Files.createTempFile(directory, prefix, suffix, ownerOnly);
            } catch (UnsupportedOperationException e) {
                // This file system takes no access list at creation: the list is set on the new, empty file below.
            }
        }
        Path file = Files.createTempFile(directory, prefix, suffix);
        if (ownerOnly != null) {
            AclFileAttributeView view = Files.getFileAttributeView(file, AclFileAttributeView.class);
            if (view != null) {
                view.setAcl(ownerOnly.value());
            }
        }
        return file;
    }

    /** An access list that names the owner of the directory only, for a file system without POSIX modes (Windows). */
    private static FileAttribute<List<AclEntry>> ownerOnlyAcl(Path directory) {
        try {
            if (Files.getFileAttributeView(directory, AclFileAttributeView.class) == null) {
                return null;
            }
            UserPrincipal owner = directory.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
            List<AclEntry> entries = List.of(AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .build());
            return new FileAttribute<>() {
                @Override
                public String name() {
                    return "acl:acl";
                }

                @Override
                public List<AclEntry> value() {
                    return entries;
                }
            };
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static boolean isPosix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static String directoryName(String value, String what) {
        if (!DIRECTORY_NAME.matcher(value).matches() || value.contains("..")) {
            throw new LumoAuthConfigException(what + " cannot be used as a directory name for a stored enrollment");
        }
        return value;
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
