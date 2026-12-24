# Test only: say who reaches the branch that splits the new block at once.
import sys
p = sys.argv[1] + '/fs/ntfs3/index.c'; s = open(p).read(); a = '\t\tfnd2 = fnd_get();\n'
assert s.count(a) == 1
open(p, 'w').write(s.replace(a, '\t\tpr_info("SPLIT caller %ps, attribute %x, subnode %d\\n", __builtin_return_address(0), le32_to_cpu(root->type), de_has_vcn(new_de));\n\n' + a))
