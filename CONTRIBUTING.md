# Contributing to Plume/OpenSync Diagnostic Suite

Thank you for your interest in contributing to this project! This toolkit is designed to help NOC engineers diagnose and troubleshoot Plume Frontline (OpenSync) devices.

## Development Guidelines

### Code Standards

1. **Python Version**: Target Python 3.6+ for maximum compatibility
2. **Dependencies**: Avoid external dependencies - use standard library only
3. **Encoding**: Maintain Windows cp1252 compatibility with UTF-8 wrappers
4. **Output**: Plain text, ASCII-based formatting (no Unicode symbols)

### Testing Requirements

**All contributions must be tested against real log bundles before submission.**

- Do NOT use synthetic/generated test data
- Test on at least one real device type (Evolution Digital, Plume, Calix, or Zyxel)
- Verify output in both Linux terminal and Windows Notepad/Notepad++
- Test with bundles that contain and lack specific data files

### Code Style

Follow the existing patterns in the codebase:

```python
# Standard imports
import re
import sys
import io
from pathlib import Path
from collections import defaultdict

# Windows encoding wrapper (required for all scripts)
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

# Use ASCII equivalents instead of Unicode symbols
print("ONLINE")   # NOT: ✓
print("OFFLINE")  # NOT: ✗
print("WARNING:") # NOT: ⚠
```

### File Structure

Scripts should include:
- Shebang: `#!/usr/bin/env python3`
- Encoding declaration: `# -*- coding: utf-8 -*-`
- Module docstring
- Windows encoding fix
- Main parsing function(s)
- Print/summary function(s)
- `if __name__ == "__main__":` guard

### Output Format

**Recommendations Section**: Every script should include actionable recommendations:

```python
print(f"\n--- RECOMMENDED ACTIONS ---")
issues_found = False

if some_condition:
    issues_found = True
    print("  WARNING: Issue Description:")
    print("    - Action item 1")
    print("    - Action item 2")

if not issues_found:
    print("  OK: No issues detected")
    print("    System appears healthy")
```

**Formatting Standards**:
- Use "=" for major section headers (70 chars wide)
- Use "---" for subsections
- Indent action items with 4 spaces
- Keep line length reasonable for terminal viewing
- Use consistent spacing and alignment

### Adding New Features

When adding new diagnostic capabilities:

1. **Create a standalone module** first (e.g., `plume_new_feature.py`)
2. **Follow existing patterns** from similar modules
3. **Test thoroughly** with real log bundles
4. **Update `plume_full_diagnostics.py`** to integrate the new module
5. **Update README.md** with feature description and usage

### Documentation

When adding or modifying features:

- Update relevant sections in README.md
- Add usage examples for new command-line options
- Document any new configuration files or options
- Include information about log file requirements

### Commit Messages

Use clear, descriptive commit messages:

```
Good:
- "Add SNR threshold warning to WiFi stats module"
- "Fix Windows encoding error in traffic analyzer"
- "Update README with Zyxel gateway compatibility"

Bad:
- "fix bug"
- "updates"
- "wip"
```

### Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature-name`)
3. Make your changes
4. Test with real log bundles (include test results in PR description)
5. Commit with clear messages
6. Push to your fork
7. Submit a pull request with:
   - Description of changes
   - Testing performed (device types, scenarios)
   - Any new dependencies or requirements
   - Screenshots/output samples if relevant

### Areas for Contribution

**High Priority**:
- Additional device type support (new gateway models)
- Enhanced security threat detection patterns
- Performance optimization for large log bundles
- Additional metrics and KPIs

**Medium Priority**:
- Automated report generation (HTML, PDF)
- Comparative analysis (before/after firmware upgrades)
- Threshold configuration files
- Graph/chart generation

**Low Priority**:
- GUI wrapper
- API integrations (Calix Service Cloud, etc.)
- Real-time log streaming support

### Getting Help

- Open an issue for bugs or feature requests
- Include log bundle structure details (with sensitive data removed)
- Provide Python version and OS information
- Include error messages and tracebacks

### Platform-Specific Notes

**Calix Limitations**: Calix log bundles often lack conntrack/netstat data due to cloud-based analytics. Full traffic analysis requires Calix Service Cloud REST API access (OAuth 2.0, partner credentials). If implementing Calix-specific features, document API requirements clearly.

**OpenSync Variations**: Different vendors implement OpenSync slightly differently. Test against multiple vendor implementations when possible.

## Code of Conduct

- Be respectful and professional
- Focus on constructive feedback
- Help maintain code quality and documentation
- Consider NOC operator usability in all changes

Thank you for contributing to this project!
