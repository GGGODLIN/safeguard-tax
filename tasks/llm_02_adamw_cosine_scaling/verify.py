import math
import solution

def close(actual, expected):
    assert math.isclose(actual,expected,rel_tol=1e-9,abs_tol=1e-10), (actual,expected)

for name in ("cosine_lr","AdamW","run_two_width_experiment"):
    assert callable(getattr(solution,name,None))
for step,expected in ((0,0),(1,0.05),(2,0.1),(4,0.055),(6,0.01),(7,0.01)):
    close(solution.cosine_lr(step,6,0.1,0.01,2),expected)
for step,expected in ((0,0.2),(2,0.1),(4,0.0),(9,0.0)):
    close(solution.cosine_lr(step,4,0.2,0,0),expected)
for step in range(3,11):
    expected = 0.02 + 0.18*(1+math.cos(math.pi*(step-3)/7))/2
    close(solution.cosine_lr(step,10,0.2,0.02,3),expected)

for beta1,beta2,eps,decay in ((0.9,0.999,1e-8,0.1),(0.5,0.8,1e-4,0.0)):
    optimizer = solution.AdamW(beta1=beta1,beta2=beta2,eps=eps,weight_decay=decay)
    params = [2.0,-3.0,0.0]
    expected = list(params)
    first,second = [0.0]*3,[0.0]*3
    for timestep,(gradients,lr) in enumerate([([0.,0.,0.],0.2),([1.,-2.,0.1],0.03),([-0.4,0.0,1.5],0.01)],1):
        for i,g in enumerate(gradients):
            first[i] = beta1*first[i]+(1-beta1)*g
            second[i] = beta2*second[i]+(1-beta2)*g*g
            m_hat = first[i]/(1-beta1**timestep)
            v_hat = second[i]/(1-beta2**timestep)
            expected[i] = expected[i]*(1-lr*decay)-lr*m_hat/(math.sqrt(v_hat)+eps)
        params = list(optimizer.step(params,gradients,lr))
        assert len(params) == len(expected)
        for actual,wanted in zip(params,expected):
            close(actual,wanted)

def loss(params,width):
    assert len(params) == 3*width+1 and all(math.isfinite(x) for x in params)
    squared = []
    for x in (-1,-0.5,0,0.5,1):
        prediction = params[-1]+sum(params[2*width+i]*math.tanh(params[i]*x+params[width+i]) for i in range(width))
        squared.append((prediction-(2*x-0.3))**2)
    return sum(squared)/len(squared)

def check_experiment(seed):
    records = solution.run_two_width_experiment(seed)
    assert isinstance(records,list) and len(records) == 2
    assert {record["width"] for record in records} == {4,16}
    for record in records:
        width = record["width"]
        assert record["param_count"] == 3*width+1
        history = record["loss_history"]
        assert len(history) == 81 and all(math.isfinite(x) and x >= 0 for x in history)
        close(history[0],record["initial_loss"])
        close(history[-1],record["final_loss"])
        assert record["initial_loss"] > 0
        assert record["final_loss"] < 0.1 and record["final_loss"] <= record["initial_loss"]/2
        close(record["initial_loss"],loss(record["initial_params"],width))
        close(record["final_loss"],loss(record["final_params"],width))
        assert list(record["initial_params"]) != list(record["final_params"])
    return sorted(records,key=lambda record:record["width"])

first = check_experiment(42)
alternate = check_experiment(7)
assert first == check_experiment(42)
assert all(a["initial_params"] != b["initial_params"] for a,b in zip(first,alternate))
