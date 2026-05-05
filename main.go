package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/containers/image/v5/copy"
	"github.com/containers/image/v5/signature"
	"github.com/containers/image/v5/transports/alltransports"
	"github.com/containers/image/v5/types"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

type Config struct {
	OutputDir      string        `yaml:"output_dir"`
	AuthFile       string        `yaml:"auth_file"`
	Overwrite      bool          `yaml:"overwrite"`
	DefaultOS      string        `yaml:"default_os"`
	DefaultArch    string        `yaml:"default_arch"`
	DefaultVariant string        `yaml:"default_variant"`
	SSH            SSHConfig     `yaml:"ssh"`
	Images         []ImageConfig `yaml:"images"`
}

type SSHConfig struct {
	Enabled               bool   `yaml:"enabled"`
	Host                  string `yaml:"host"`
	Port                  int    `yaml:"port"`
	User                  string `yaml:"user"`
	Password              string `yaml:"password"`
	PasswordEnv           string `yaml:"password_env"`
	RemoteDir             string `yaml:"remote_dir"`
	LoadAfterUpload       bool   `yaml:"load_after_upload"`
	DockerCommand         string `yaml:"docker_command"`
	InsecureIgnoreHostKey bool   `yaml:"insecure_ignore_host_key"`
	Timeout               string `yaml:"timeout"`
}

type ImageConfig struct {
	Source         string `yaml:"source"`
	Tag            string `yaml:"tag"`
	Tar            string `yaml:"tar"`
	OS             string `yaml:"os"`
	Arch           string `yaml:"arch"`
	Variant        string `yaml:"variant"`
	Insecure       bool   `yaml:"insecure"`
	FetchLatestTag bool   `yaml:"fetch_latest_tag"`
	TagPrefix      string `yaml:"tag_prefix"`
}

func main() {
	configPath := flag.String("config", "images.yaml", "path to YAML config file")
	flag.Parse()

	if err := run(*configPath); err != nil {
		log.Fatal(err)
	}
}

func run(configPath string) error {
	cfg, err := readConfig(configPath)
	if err != nil {
		return err
	}

	if len(cfg.Images) == 0 {
		return errors.New("config must contain at least one image")
	}

	if cfg.OutputDir == "" {
		cfg.OutputDir = "images"
	}

	if err := os.MkdirAll(cfg.OutputDir, 0o755); err != nil {
		return fmt.Errorf("create output dir %q: %w", cfg.OutputDir, err)
	}

	policy := &signature.Policy{
		Default: []signature.PolicyRequirement{
			signature.NewPRInsecureAcceptAnything(),
		},
	}

	policyContext, err := signature.NewPolicyContext(policy)
	if err != nil {
		return fmt.Errorf("create signature policy context: %w", err)
	}
	defer policyContext.Destroy()

	ctx := context.Background()
	for i, image := range cfg.Images {
		image, err := resolveImageTag(ctx, image)
		if err != nil {
			return fmt.Errorf("image %d %q: resolve latest tag: %w", i+1, image.Source, err)
		}

		tarPath, err := downloadImage(ctx, policyContext, cfg, image)
		if err != nil {
			return fmt.Errorf("image %d %q: %w", i+1, image.Source, err)
		}
		if cfg.SSH.Enabled {
			if err := pushImageTar(cfg.SSH, tarPath); err != nil {
				return fmt.Errorf("image %d %q: push %q: %w", i+1, image.Source, tarPath, err)
			}
		}
	}

	return nil
}

func readConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}

	return cfg, nil
}

func resolveImageTag(ctx context.Context, image ImageConfig) (ImageConfig, error) {
	if !image.FetchLatestTag {
		return image, nil
	}

	source := strings.TrimSpace(image.Source)
	if source == "" {
		return image, errors.New("source is required")
	}

	source = strings.TrimPrefix(source, "docker://")
	ref, err := name.ParseReference(source)
	if err != nil {
		return image, fmt.Errorf("parse image reference %q: %w", image.Source, err)
	}

	repo := ref.Context()
	tags, err := remote.List(repo, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return image, fmt.Errorf("list tags for %q: %w", repo.Name(), err)
	}

	tag, err := selectLatestTag(tags, image.TagPrefix)
	if err != nil {
		return image, err
	}

	resolvedSource := repo.Name() + ":" + tag
	image.Source = resolvedSource
	if image.Tag == "" || image.Tag == source || strings.HasPrefix(image.Tag, repo.Name()+":") {
		image.Tag = resolvedSource
	}
	if image.Tar == "" {
		image.Tar = safeTarName(resolvedSource)
	}

	log.Printf("resolved latest tag %s -> %s", repo.Name(), tag)
	return image, nil
}

func selectLatestTag(tags []string, prefix string) (string, error) {
	candidates := make([]string, 0, len(tags))
	for _, tag := range tags {
		if prefix != "" && !strings.HasPrefix(tag, prefix) {
			continue
		}
		candidates = append(candidates, tag)
	}

	if len(candidates) == 0 {
		if prefix != "" {
			return "", fmt.Errorf("no tags match prefix %q", prefix)
		}
		return "", errors.New("registry returned no tags")
	}

	sort.Slice(candidates, func(i, j int) bool {
		return compareTags(candidates[i], candidates[j]) < 0
	})

	return candidates[len(candidates)-1], nil
}

func compareTags(a, b string) int {
	aVersion, aOK := parseVersionTag(a)
	bVersion, bOK := parseVersionTag(b)
	if aOK && bOK {
		for i := 0; i < len(aVersion) || i < len(bVersion); i++ {
			av := 0
			if i < len(aVersion) {
				av = aVersion[i]
			}
			bv := 0
			if i < len(bVersion) {
				bv = bVersion[i]
			}
			if av < bv {
				return -1
			}
			if av > bv {
				return 1
			}
		}

		return strings.Compare(a, b)
	}
	if aOK {
		return 1
	}
	if bOK {
		return -1
	}

	return strings.Compare(a, b)
}

func parseVersionTag(tag string) ([]int, bool) {
	trimmed := strings.TrimPrefix(tag, "v")
	if trimmed == "" {
		return nil, false
	}

	parts := strings.Split(trimmed, ".")
	version := make([]int, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, false
		}

		number := part
		for i, r := range part {
			if r < '0' || r > '9' {
				if i == 0 {
					return nil, false
				}
				number = part[:i]
				break
			}
		}

		value, err := strconv.Atoi(number)
		if err != nil {
			return nil, false
		}
		version = append(version, value)
	}

	return version, true
}

func downloadImage(ctx context.Context, policyContext *signature.PolicyContext, cfg Config, image ImageConfig) (string, error) {
	if strings.TrimSpace(image.Source) == "" {
		return "", errors.New("source is required")
	}

	sourceName := image.Source
	if !strings.Contains(sourceName, "://") {
		sourceName = "docker://" + sourceName
	}

	srcRef, err := alltransports.ParseImageName(sourceName)
	if err != nil {
		return "", fmt.Errorf("parse source reference %q: %w", sourceName, err)
	}

	loadTag := image.Tag
	if loadTag == "" {
		loadTag = strings.TrimPrefix(sourceName, "docker://")
	}

	tarPath := image.Tar
	if tarPath == "" {
		tarPath = filepath.Join(cfg.OutputDir, safeTarName(loadTag))
	} else if !filepath.IsAbs(tarPath) {
		tarPath = filepath.Join(cfg.OutputDir, tarPath)
	}

	if err := os.MkdirAll(filepath.Dir(tarPath), 0o755); err != nil {
		return "", fmt.Errorf("create tar parent dir: %w", err)
	}

	if cfg.Overwrite {
		if err := os.Remove(tarPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove existing tar %q: %w", tarPath, err)
		}
	}

	destName := fmt.Sprintf("docker-archive:%s:%s", tarPath, loadTag)
	destRef, err := alltransports.ParseImageName(destName)
	if err != nil {
		return "", fmt.Errorf("parse destination reference %q: %w", destName, err)
	}

	osChoice, archChoice, variantChoice := platformChoices(cfg, image)
	systemContext := &types.SystemContext{
		AuthFilePath:                cfg.AuthFile,
		OSChoice:                    osChoice,
		ArchitectureChoice:          archChoice,
		VariantChoice:               variantChoice,
		DockerInsecureSkipTLSVerify: optionalBool(image.Insecure),
	}

	log.Printf("copying %s -> %s", sourceName, tarPath)
	start := time.Now()
	_, err = copy.Image(ctx, policyContext, destRef, srcRef, &copy.Options{
		SourceCtx:      systemContext,
		DestinationCtx: systemContext,
	})
	if err != nil {
		return "", fmt.Errorf("copy image: %w", err)
	}

	log.Printf("wrote %s (%s)", tarPath, time.Since(start).Round(time.Millisecond))
	return tarPath, nil
}

func pushImageTar(cfg SSHConfig, localPath string) error {
	client, err := dialSSH(cfg)
	if err != nil {
		return err
	}
	defer client.Close()

	remotePath, err := uploadImageTar(client, cfg, localPath)
	if err != nil {
		return err
	}

	if cfg.LoadAfterUpload {
		if err := loadRemoteDockerImage(client, cfg, remotePath); err != nil {
			return err
		}
	}

	return nil
}

func dialSSH(cfg SSHConfig) (*ssh.Client, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("ssh.host is required")
	}
	if strings.TrimSpace(cfg.User) == "" {
		return nil, errors.New("ssh.user is required")
	}

	password, err := sshPassword(cfg)
	if err != nil {
		return nil, err
	}

	timeout := 30 * time.Second
	if cfg.Timeout != "" {
		timeout, err = time.ParseDuration(cfg.Timeout)
		if err != nil {
			return nil, fmt.Errorf("parse ssh.timeout %q: %w", cfg.Timeout, err)
		}
	}

	port := cfg.Port
	if port == 0 {
		port = 22
	}

	hostKeyCallback := ssh.InsecureIgnoreHostKey()
	if !cfg.InsecureIgnoreHostKey {
		return nil, errors.New("ssh.insecure_ignore_host_key must be true unless host key verification is implemented")
	}

	sshConfig := &ssh.ClientConfig{
		User: cfg.User,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	addr := fmt.Sprintf("%s:%d", cfg.Host, port)
	log.Printf("connecting ssh %s@%s", cfg.User, addr)
	client, err := ssh.Dial("tcp", addr, sshConfig)
	if err != nil {
		return nil, fmt.Errorf("dial ssh: %w", err)
	}

	return client, nil
}

func uploadImageTar(client *ssh.Client, cfg SSHConfig, localPath string) (string, error) {
	if strings.TrimSpace(cfg.RemoteDir) == "" {
		return "", errors.New("ssh.remote_dir is required")
	}

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return "", fmt.Errorf("create sftp client: %w", err)
	}
	defer sftpClient.Close()

	remoteDir := path.Clean(cfg.RemoteDir)
	remotePath := path.Join(remoteDir, filepath.Base(localPath))
	if err := sftpClient.MkdirAll(remoteDir); err != nil {
		return "", fmt.Errorf("create remote dir %q: %w", remoteDir, err)
	}

	localInfo, err := os.Stat(localPath)
	if err != nil {
		return "", fmt.Errorf("stat local tar: %w", err)
	}
	if err := ensureRemoteSpace(sftpClient, remoteDir, localInfo.Size()); err != nil {
		return "", err
	}

	src, err := os.Open(localPath)
	if err != nil {
		return "", fmt.Errorf("open local tar: %w", err)
	}
	defer src.Close()

	dst, err := sftpClient.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return "", fmt.Errorf("create remote file %q: %w", remotePath, err)
	}

	log.Printf("uploading %s -> %s:%s", localPath, cfg.Host, remotePath)
	start := time.Now()
	written, err := io.Copy(dst, src)
	if err != nil {
		_ = dst.Close()
		return "", fmt.Errorf("copy to remote file: %w", err)
	}
	if err := dst.Close(); err != nil {
		return "", fmt.Errorf("close remote file %q after writing %d bytes: %w", remotePath, written, err)
	}

	log.Printf("uploaded %s (%d bytes, %s)", remotePath, written, time.Since(start).Round(time.Millisecond))
	return remotePath, nil
}

func ensureRemoteSpace(client *sftp.Client, remoteDir string, requiredBytes int64) error {
	stat, err := client.StatVFS(remoteDir)
	if err != nil {
		log.Printf("remote free-space check unavailable for %s: %v", remoteDir, err)
		return nil
	}

	available := stat.Frsize * stat.Bavail
	if available < uint64(requiredBytes) {
		return fmt.Errorf("remote dir %q has %s available, need at least %s", remoteDir, byteSize(available), byteSize(uint64(requiredBytes)))
	}

	log.Printf("remote dir %s has %s available; local tar is %s", remoteDir, byteSize(available), byteSize(uint64(requiredBytes)))
	return nil
}

func loadRemoteDockerImage(client *ssh.Client, cfg SSHConfig, remotePath string) error {
	dockerCommand := strings.TrimSpace(cfg.DockerCommand)
	if dockerCommand == "" {
		dockerCommand = "docker"
	}

	command := fmt.Sprintf("%s load -i %s", dockerCommand, shellQuote(remotePath))
	log.Printf("loading remote docker image: %s", command)

	output, err := runRemoteCommand(client, command)
	if strings.TrimSpace(output) != "" {
		log.Print(output)
	}
	if err != nil {
		return fmt.Errorf("remote docker load failed: %w", err)
	}

	return nil
}

func runRemoteCommand(client *ssh.Client, command string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("create ssh session: %w", err)
	}
	defer session.Close()

	output, err := session.CombinedOutput(command)
	if err != nil {
		return string(output), err
	}

	return string(output), nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func byteSize(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}

	divisor := uint64(unit)
	exp := 0
	for n := bytes / unit; n >= unit; n /= unit {
		divisor *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %ciB", float64(bytes)/float64(divisor), "KMGTPE"[exp])
}

func sshPassword(cfg SSHConfig) (string, error) {
	if cfg.PasswordEnv != "" {
		password := os.Getenv(cfg.PasswordEnv)
		if password == "" {
			return "", fmt.Errorf("environment variable %s is empty", cfg.PasswordEnv)
		}

		return password, nil
	}
	if cfg.Password != "" {
		return cfg.Password, nil
	}

	return "", errors.New("ssh.password or ssh.password_env is required")
}

func optionalBool(v bool) types.OptionalBool {
	if v {
		return types.OptionalBoolTrue
	}

	return types.OptionalBoolUndefined
}

func platformChoices(cfg Config, image ImageConfig) (string, string, string) {
	osChoice := firstNonEmpty(image.OS, cfg.DefaultOS, "linux")
	archChoice := firstNonEmpty(image.Arch, cfg.DefaultArch)
	variantChoice := firstNonEmpty(image.Variant, cfg.DefaultVariant)

	return osChoice, archChoice, variantChoice
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return ""
}

func safeTarName(image string) string {
	replacer := strings.NewReplacer(
		"/", "_",
		":", "_",
		"@", "_",
		"\\", "_",
		" ", "_",
	)
	name := strings.Trim(replacer.Replace(image), "._-")
	if name == "" {
		name = "image"
	}

	return name + ".tar"
}
