package dsig

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/beevik/etree"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/russellhaering/goxmldsig/types"
)

const (
	// XPathFilter2AlgorithmId identifies the XML-Signature XPath Filter 2.0
	// transform. It is also the namespace of its XPath elements.
	XPathFilter2AlgorithmId AlgorithmID = "http://www.w3.org/2002/06/xmldsig-filter2"

	XPathTag   = "XPath"
	FilterAttr = "Filter"

	// XPathFilterSubtract is the only supported value of the Filter attribute.
	XPathFilterSubtract = "subtract"

	xpathFilter2Prefix = "dsig-xpath"
)

// XPathFilter is an XPath element of an XML-Signature XPath Filter 2.0
// transform (https://www.w3.org/TR/xmldsig-filter2/).
//
// This package implements the subset of the transform that lets one
// signature exclude another from its digest, as the "separate hybrid"
// signatures of Müller and Oupický, "Post-quantum XML and SAML Single
// Sign-On" (PoPETs 2024, Section 7.2.2) do with "/saml2p:*/ds:Signature[1]".
// Anything outside this subset is rejected:
//
//   - Filter must be "subtract". "intersect" and "union" are not supported.
//   - XPath must be an absolute location path of one or more child steps.
//     Each step is a name test, either "*", "prefix:*" or "prefix:local",
//     optionally followed by one positional predicate "[n]" with n >= 1.
//     Whitespace is allowed between these tokens. Unprefixed names, the
//     "xml" and "xmlns" prefixes, other axes, abbreviations such as "//",
//     "." and "..", functions such as here() and id(), variables, other
//     predicates and operators are rejected.
//   - The expression is evaluated with the signed element as the document
//     element. It must not select that element itself.
//
// Each selected element is removed, with its attributes and descendants,
// from the data that is digested (Section 3.4).
type XPathFilter struct {
	// Filter is the set operation. It must be XPathFilterSubtract.
	Filter string

	// XPath is the location path of the elements to subtract.
	XPath string

	// Namespaces maps the prefixes used in XPath to namespace URIs. When
	// signing, they are declared on the XPath element.
	Namespaces map[string]string
}

// xpathStep is a child step of a location path in the supported subset.
type xpathStep struct {
	// namespace is the namespace URI of the name test, or empty if the name
	// test is "*".
	namespace string
	// local is the local name of the name test, or "*" for any local name.
	local string
	// position is the 1-based position of the positional predicate, or 0 if
	// the step has none.
	position int
}

func (s xpathStep) matches(namespace, local string) bool {
	if s.namespace != "" && s.namespace != namespace {
		return false
	}
	return s.local == "*" || s.local == local
}

// ExprWhitespace, XPath 1.0, Section 3.7.
const xpathWhitespace = " \t\r\n"

// parseXPathFilter parses an expression of the subset described on
// XPathFilter. lookupPrefix resolves a namespace prefix to its URI.
func parseXPathFilter(expression string, lookupPrefix func(string) (string, error)) ([]xpathStep, error) {
	unsupported := func(reason string) error {
		return fmt.Errorf("unsupported XPath filter expression %q: %s", expression, reason)
	}

	s := strings.TrimLeft(expression, xpathWhitespace)
	if s == "" {
		return nil, unsupported("empty expression")
	}

	var steps []xpathStep
	for s != "" {
		if s[0] != '/' {
			return nil, unsupported("only absolute location paths of child steps are supported")
		}
		s = strings.TrimLeft(s[1:], xpathWhitespace)

		end := strings.IndexAny(s, "/["+xpathWhitespace)
		if end < 0 {
			end = len(s)
		}
		nameTest := s[:end]
		s = strings.TrimLeft(s[end:], xpathWhitespace)

		var step xpathStep
		switch prefix, local, hasPrefix := strings.Cut(nameTest, ":"); {
		case nameTest == "":
			return nil, unsupported("every step must be a name test")
		case nameTest == "*":
			step.local = "*"
		case !hasPrefix:
			return nil, unsupported("unprefixed name tests are not supported")
		case !isNCName(prefix) || (local != "*" && !isNCName(local)):
			return nil, unsupported("invalid name test " + nameTest)
		case prefix == "xml" || prefix == "xmlns":
			return nil, unsupported("reserved prefix " + prefix)
		default:
			namespace, err := lookupPrefix(prefix)
			if err != nil {
				return nil, unsupported("undeclared prefix " + prefix)
			}
			if namespace == "" || namespace == etreeutils.XMLNamespace {
				return nil, unsupported("invalid namespace for prefix " + prefix)
			}
			step.namespace = namespace
			step.local = local
		}

		if strings.HasPrefix(s, "[") {
			s = strings.TrimLeft(s[1:], xpathWhitespace)
			end := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
			if end < 0 {
				end = len(s)
			}
			position, err := strconv.Atoi(s[:end])
			if err != nil || position < 1 {
				return nil, unsupported("only positional predicates [n] with n >= 1 are supported")
			}
			s = strings.TrimLeft(s[end:], xpathWhitespace)
			if !strings.HasPrefix(s, "]") {
				return nil, unsupported("only positional predicates [n] with n >= 1 are supported")
			}
			s = strings.TrimLeft(s[1:], xpathWhitespace)
			step.position = position
		}

		steps = append(steps, step)
	}

	return steps, nil
}

// isNCName reports whether s is a non-colonized name. Letters, digits and
// the punctuation allowed by XML Namespaces are accepted; combining
// characters and extenders are not.
func isNCName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_' || unicode.IsLetter(r):
		case i > 0 && (r == '-' || r == '.' || unicode.IsDigit(r)):
		default:
			return false
		}
	}
	return true
}

// selectXPath returns the elements selected by steps, in document order,
// with root as the document element.
func selectXPath(root *etree.Element, steps []xpathStep) ([]*etree.Element, error) {
	type node struct {
		el  *etree.Element
		ctx etreeutils.NSContext
	}

	documentCtx, err := etreeutils.NSBuildParentContext(root)
	if err != nil {
		return nil, err
	}

	// The first step selects among the children of the root node, whose only
	// element child is the document element (XPath 1.0, Section 5.1).
	contexts := []node{{ctx: documentCtx}}
	for _, step := range steps {
		var selected []node
		for _, parent := range contexts {
			children := []*etree.Element{root}
			if parent.el != nil {
				children = parent.el.ChildElements()
			}

			var matched []node
			for _, child := range children {
				ctx, err := parent.ctx.SubContext(child)
				if err != nil {
					return nil, err
				}
				namespace, err := ctx.LookupPrefix(child.Space)
				if err != nil {
					return nil, err
				}
				// An unprefixed element outside any default namespace
				// declaration resolves to the XML namespace in an NSContext.
				if child.Space == "" && namespace == etreeutils.XMLNamespace {
					namespace = ""
				}
				if step.matches(namespace, child.Tag) {
					matched = append(matched, node{el: child, ctx: ctx})
				}
			}

			if step.position > 0 {
				if step.position > len(matched) {
					continue
				}
				matched = matched[step.position-1 : step.position]
			}
			selected = append(selected, matched...)
		}
		contexts = selected
	}

	elements := make([]*etree.Element, 0, len(contexts))
	for _, n := range contexts {
		if n.el == root {
			return nil, errors.New("XPath filter must not select the signed element")
		}
		elements = append(elements, n.el)
	}
	return elements, nil
}

// selectXPathFilters returns the elements of root that filters subtract.
func selectXPathFilters(root *etree.Element, filters []XPathFilter) ([]*etree.Element, error) {
	if len(filters) == 0 {
		return nil, errors.New("XPath filter transform without XPath elements")
	}

	var selected []*etree.Element
	for _, filter := range filters {
		if filter.Filter != XPathFilterSubtract {
			return nil, fmt.Errorf("unsupported XPath filter operation %q", filter.Filter)
		}

		steps, err := parseXPathFilter(filter.XPath, func(prefix string) (string, error) {
			namespace, ok := filter.Namespaces[prefix]
			if !ok {
				return "", etreeutils.ErrUndeclaredNSPrefix{Prefix: prefix}
			}
			return namespace, nil
		})
		if err != nil {
			return nil, err
		}

		elements, err := selectXPath(root, steps)
		if err != nil {
			return nil, err
		}
		selected = append(selected, elements...)
	}
	return selected, nil
}

// selectXPathFilters returns the elements of root that the XPath elements of
// a transform of sig subtract.
func (sig *signature) selectXPathFilters(root *etree.Element, xpaths []types.XPathFilter2) ([]*etree.Element, error) {
	filters := make([]XPathFilter, 0, len(xpaths))
	for _, xpath := range xpaths {
		nsCtx, err := sig.xpathNamespaceContext(xpath.Expression)
		if err != nil {
			return nil, err
		}
		filters = append(filters, XPathFilter{
			Filter:     xpath.Filter,
			XPath:      xpath.Expression,
			Namespaces: nsCtx.Prefixes(),
		})
	}
	return selectXPathFilters(root, filters)
}

// xpathNamespaceContext returns the namespace declarations in scope for the
// XPath element of sig with the given expression, as it appeared in the
// document (XPath Filter 2.0, Section 3.3). Canonicalization of SignedInfo
// may drop these declarations, since prefixes used only in text content are
// not visibly utilized.
func (sig *signature) xpathNamespaceContext(expression string) (etreeutils.NSContext, error) {
	signatureEl := sig.UnderlyingElement()
	nsCtx, err := etreeutils.NSBuildParentContext(signatureEl)
	if err != nil {
		return nsCtx, err
	}
	nsCtx, err = nsCtx.SubContext(signatureEl)
	if err != nil {
		return nsCtx, err
	}

	var found []etreeutils.NSContext
	err = etreeutils.NSFindIterateCtx(nsCtx, sig.signedInfo, XPathFilter2AlgorithmId.String(), XPathTag,
		func(ctx etreeutils.NSContext, el *etree.Element) error {
			if el.Text() == expression {
				found = append(found, ctx)
			}
			return nil
		})
	if err != nil {
		return nsCtx, err
	}
	if len(found) != 1 {
		return nsCtx, fmt.Errorf("found %d XPath elements with the expression %q, expected 1", len(found), expression)
	}
	return found[0], nil
}

// removeSubtrees returns a copy of el without the selected descendants.
func removeSubtrees(el *etree.Element, selected []*etree.Element) *etree.Element {
	paths := make([][]int, 0, len(selected))
	for _, s := range selected {
		paths = append(paths, mapPathToElement(el, s))
	}

	el = el.Copy()
	targets := make([]*etree.Element, 0, len(paths))
	for _, path := range paths {
		if target := elementAtPath(el, path); target != nil {
			targets = append(targets, target)
		}
	}
	for _, target := range targets {
		removeElement(target)
	}
	return el
}

func (ctx *SigningContext) createXPathFilterTransform(transforms *etree.Element) {
	transform := ctx.createNamespacedElement(transforms, TransformTag)
	transform.CreateAttr(AlgorithmAttr, XPathFilter2AlgorithmId.String())

	for _, filter := range ctx.XPathFilters {
		xpath := transform.CreateElement(XPathTag)
		xpath.Space = xpathFilter2Prefix
		xpath.CreateAttr("xmlns:"+xpathFilter2Prefix, XPathFilter2AlgorithmId.String())
		for _, prefix := range slices.Sorted(maps.Keys(filter.Namespaces)) {
			xpath.CreateAttr("xmlns:"+prefix, filter.Namespaces[prefix])
		}
		xpath.CreateAttr(FilterAttr, filter.Filter)
		xpath.SetText(filter.XPath)
	}
}

func validateXPathFilterNamespaces(filters []XPathFilter) error {
	for _, filter := range filters {
		for prefix, namespace := range filter.Namespaces {
			switch {
			case !isNCName(prefix), prefix == "xml", prefix == "xmlns":
				return fmt.Errorf("invalid XPath filter namespace prefix %q", prefix)
			case prefix == xpathFilter2Prefix && namespace != XPathFilter2AlgorithmId.String():
				return fmt.Errorf("XPath filter namespace prefix %q is reserved", prefix)
			case namespace == "":
				return fmt.Errorf("empty namespace for XPath filter prefix %q", prefix)
			}
		}
	}
	return nil
}
