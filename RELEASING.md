# Releasing AutoTimeliner

## One-time PyPI setup (trusted publishing)

The release workflow publishes without stored tokens, but PyPI must know
this repository first:

1. Create the `autotimeliner` project on PyPI, or add a pending publisher
   if the project does not exist yet.
2. In the project's Publishing settings, add a GitHub trusted publisher:
   owner `andreafortuna`, repository `autotimeliner`, workflow
   `release.yml`, environment `pypi`.
3. In the GitHub repository settings, create the `pypi` environment
   (optionally with a required reviewer).

## Cutting a release

1. Update `version` in `pyproject.toml` and the fallback in
   `src/autotimeliner/__init__.py`.
2. Move the changelog section from Unreleased to the release date.
3. Run the test suite and a documented run on a public sample image;
   record command, manifest and headline counts in the release notes.
4. Tag and push: `git tag v2.1.0 && git push origin v2.1.0`.
   The tag triggers build and PyPI publication.
5. Create the GitHub release from the tag with the changelog section.
