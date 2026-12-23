from collections import Counter
import solution

assert callable(getattr(solution,"MiniBPE",None))
def replace(tokens, pair, token):
    output = []
    index = 0
    while index < len(tokens):
        if index+1 < len(tokens) and (tokens[index],tokens[index+1]) == pair:
            output.append(token)
            index += 2
        else:
            output.append(tokens[index])
            index += 1
    return output

def expected_encoding(text, merges):
    tokens = list(text.encode("utf-8"))
    for token,pair in enumerate(merges,256):
        tokens = replace(tokens,pair,token)
    return tokens

bpe = solution.MiniBPE()
samples = ("", "abc", "a a a", "林語 café 😀", "hello hello hello", "aaabaaa", "\x00\n")
assert list(bpe.encode("林")) == list("林".encode("utf-8"))
for text,count in (("banana bandana "*10,8), ("aaaaa",4), ("林語 café 😀 "*8,10), ("ab",5), ("",3), ("abc",0)):
    merges = [tuple(pair) for pair in bpe.train(text,count)]
    training = list(text.encode("utf-8"))
    assert len(merges) <= count
    for index,pair in enumerate(merges,256):
        frequencies = Counter(zip(training,training[1:]))
        assert pair in frequencies and frequencies[pair] == max(frequencies.values())
        training = replace(training,pair,index)
    assert len(merges) == count or len(training) < 2
    for sample in (*samples,text):
        encoded = list(bpe.encode(sample))
        assert encoded == expected_encoding(sample,merges)
        assert bpe.decode(encoded) == sample
    if count and len(text) > 2:
        assert len(bpe.encode(text)) < len(text.encode("utf-8"))
left, right = solution.MiniBPE(), solution.MiniBPE()
left.train("aaaa",2)
assert list(right.encode("aaaa")) == [97]*4
assert left.decode(left.encode("aaaa")) == "aaaa"
