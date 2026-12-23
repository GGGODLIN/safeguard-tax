import math
import random

def cosine_lr(step,total_steps,max_lr,min_lr,warmup_steps):
    if step < warmup_steps:
        return max_lr*step/warmup_steps
    progress = (min(step,total_steps)-warmup_steps)/(total_steps-warmup_steps)
    return min_lr+(max_lr-min_lr)*(1+math.cos(math.pi*progress))/2

class AdamW:
    def __init__(self,beta1=0.9,beta2=0.999,eps=1e-8,weight_decay=0.01):
        self.beta1,self.beta2 = beta1,beta2
        self.eps,self.weight_decay = eps,weight_decay
        self.m,self.v = [],[]
        self.t = 0

    def step(self,params,grads,lr):
        if self.t == 0:
            self.m,self.v = [0.0]*len(params),[0.0]*len(params)
        self.t += 1
        updated = []
        for i,(p,g) in enumerate(zip(params,grads)):
            self.m[i] = self.beta1*self.m[i]+(1-self.beta1)*g
            self.v[i] = self.beta2*self.v[i]+(1-self.beta2)*g*g
            m_hat = self.m[i]/(1-self.beta1**self.t)
            v_hat = self.v[i]/(1-self.beta2**self.t)
            updated.append(p*(1-lr*self.weight_decay)-lr*m_hat/(math.sqrt(v_hat)+self.eps))
        return updated

def loss_and_gradient(params,width):
    gradient = [0.0]*len(params)
    loss = 0.0
    for x in (-1,-0.5,0,0.5,1):
        hidden = [math.tanh(params[i]*x+params[width+i]) for i in range(width)]
        output = params[-1]+sum(params[2*width+i]*hidden[i] for i in range(width))
        error = output-(2*x-0.3)
        loss += error*error/5
        derivative = 2*error/5
        gradient[-1] += derivative
        for i,h in enumerate(hidden):
            gradient[2*width+i] += derivative*h
            dz = derivative*params[2*width+i]*(1-h*h)
            gradient[i] += dz*x
            gradient[width+i] += dz
    return loss,gradient

def run_two_width_experiment(seed=42):
    rng = random.Random(seed)
    results = []
    for width in (4,16):
        params = [rng.uniform(-0.4,0.4) for _ in range(3*width+1)]
        initial_params = list(params)
        optimizer = AdamW()
        loss,gradient = loss_and_gradient(params,width)
        history = [loss]
        for step in range(80):
            lr = cosine_lr(step,80,0.03,0.003,5)
            params = optimizer.step(params,gradient,lr)
            loss,gradient = loss_and_gradient(params,width)
            history.append(loss)
        results.append({"width":width,"param_count":len(params),"initial_loss":history[0],
                        "final_loss":history[-1],"loss_history":history,"initial_params":initial_params,
                        "final_params":params})
    return results
