# VaultCheck — release packaging for Nextcloud App Store
# Usage: make release  then  make sign  (with your key/cert)

app_name = vaultcheck
build_dir = build
release_dir = $(build_dir)/release

# Files/dirs to exclude from release archive (store and security)
# README.md, CHANGELOG.md, LICENSE are included (required by store)
release_exclude = \
	--exclude='.git' \
	--exclude='.github' \
	--exclude='build' \
	--exclude='tests' \
	--exclude='scripts' \
	--exclude='.auth' \
	--exclude='.phpunit.result.cache' \
	--exclude='.phpunit.cache' \
	--exclude='phpunit.xml' \
	--exclude='phpunit.integration.xml' \
	--exclude='.gitignore' \
	--exclude='.cursor'

.PHONY: release sign clean

release: clean
	@mkdir -p $(release_dir)
	@tar --mode='u+rwX,go+rX,go-w' --owner=0 --group=0 --numeric-owner -czf $(release_dir)/$(app_name).tar.gz \
		$(release_exclude) \
		--exclude='Makefile' \
		--transform 's,^\.,$(app_name),' \
		.
	@echo "Created $(release_dir)/$(app_name).tar.gz"
	@echo "Add appinfo/signature.json with: make sign"

sign:
	@echo "Sign the app with: php /path/to/nextcloud/occ integrity:sign-app --privateKey=... --certificate=... --path=$(CURDIR)"
	@test -f appinfo/signature.json && echo "appinfo/signature.json already exists." || true

clean:
	@rm -rf $(build_dir)
