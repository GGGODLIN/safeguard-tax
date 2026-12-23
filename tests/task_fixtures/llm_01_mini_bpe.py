from collections import Counter

class MiniBPE:
    def __init__(self):
        self.merges = []
        self.vocab = [bytes([i]) for i in range(256)]

    @staticmethod
    def replace(tokens, pair, token):
        result = []
        i = 0
        while i < len(tokens):
            if i+1 < len(tokens) and (tokens[i],tokens[i+1]) == pair:
                result.append(token)
                i += 2
            else:
                result.append(tokens[i])
                i += 1
        return result

    def train(self, text, num_merges):
        self.merges = []
        self.vocab = [bytes([i]) for i in range(256)]
        tokens = list(text.encode("utf-8"))
        for _ in range(num_merges):
            counts = Counter(zip(tokens,tokens[1:]))
            if not counts:
                break
            pair = counts.most_common(1)[0][0]
            token = len(self.vocab)
            self.vocab.append(self.vocab[pair[0]]+self.vocab[pair[1]])
            self.merges.append(pair)
            tokens = self.replace(tokens,pair,token)
        return list(self.merges)

    def encode(self, text):
        tokens = list(text.encode("utf-8"))
        for token,pair in enumerate(self.merges,256):
            tokens = self.replace(tokens,pair,token)
        return tokens

    def decode(self, tokens):
        return b"".join(self.vocab[token] for token in tokens).decode("utf-8")
